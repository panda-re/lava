from typing import List, Union, Any, Optional, Dict, cast
import random
from dataclasses import dataclass
from enum import IntEnum
import os
import hashlib
from pathlib import Path
from sqlalchemy.ext.associationproxy import association_proxy
from sqlalchemy import ForeignKey, create_engine
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import declarative_base
from sqlalchemy.ext.orderinglist import ordering_list
from sqlalchemy.orm import joinedload, load_only, relationship, sessionmaker, composite, Mapped, mapped_column
from sqlalchemy.sql.expression import func
from sqlalchemy.types import BigInteger, Boolean, Integer, Text
from sqlalchemy.engine.url import URL
from sqlalchemy.types import TypeDecorator
from sqlalchemy import UniqueConstraint, Index
from sqlalchemy.dialects.postgresql import ARRAY

Base = declarative_base()

class FileTaint(Base):
    """An input path, content hash, invocation, target, and mining completion marker."""
    __tablename__ = 'filetaint'
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    filename: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(Text, nullable=False)
    command: Mapped[str] = mapped_column(Text, nullable=False)
    architecture: Mapped[str] = mapped_column(Text, nullable=False)
    complete: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    __table_args__ = (UniqueConstraint('filename', 'sha256', 'command', 'architecture', name='FileTaintUniq'),)

    @staticmethod
    def _sha256_file(filename: Path) -> str:
        digest = hashlib.sha256()
        with filename.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def resolve_input_path(filename, input_root, expected_sha256=None) -> Path:
        """Resolve a stored seed name under the local input root.

        Absolute paths from older databases are mapped by their path suffix
        below an ``inputs`` directory, and only accepted if the local file
        content matches the stored hash.
        """
        root = Path(input_root).resolve()
        stored = Path(filename)
        if stored.is_absolute():
            try:
                relative = stored.resolve().relative_to(root)
                candidates = [relative]
            except ValueError:
                parts = stored.parts
                candidates = [
                    Path(*parts[index + 1:])
                    for index, part in enumerate(parts[:-1])
                    if part == "inputs"
                ]
        else:
            if ".." in stored.parts:
                raise ValueError(f"Input path escapes configured input directory: {filename}")
            candidates = [stored]

        resolved = {}
        for relative in candidates:
            if not relative.parts or relative.is_absolute() or ".." in relative.parts:
                continue
            path = (root / relative).resolve()
            try:
                path.relative_to(root)
            except ValueError:
                continue
            if not path.is_file():
                continue
            if expected_sha256 and FileTaint._sha256_file(path) != expected_sha256:
                continue
            resolved[path] = path

        if len(resolved) > 1:
            raise ValueError(
                f"Stored input path {filename!r} matches multiple files under {root}"
            )
        if not resolved:
            expected = f" with SHA-256 {expected_sha256}" if expected_sha256 else ""
            raise FileNotFoundError(
                f"Input {filename!r}{expected} does not resolve under {root}"
            )
        return next(iter(resolved.values()))

    @staticmethod
    def identity(filename, command, architecture, input_root):
        input_root = Path(input_root).resolve()
        path = FileTaint.resolve_input_path(filename, input_root)
        relative_filename = path.relative_to(input_root).as_posix()
        return dict(
            filename=relative_filename,
            sha256=FileTaint._sha256_file(path),
            command=command,
            architecture=architecture,
        )

    @staticmethod
    def find_existing(session, identity, input_root):
        """Find an exact identity or a matching legacy absolute-path row."""
        exact = session.query(FileTaint).filter_by(**identity).first()
        if exact is not None:
            return exact

        root = Path(input_root).resolve()
        legacy_rows = session.query(FileTaint).filter_by(
            sha256=identity["sha256"],
            command=identity["command"],
            architecture=identity["architecture"],
        ).all()
        matches = []
        for row in legacy_rows:
            try:
                local_path = FileTaint.resolve_input_path(
                    row.filename, root, expected_sha256=identity["sha256"]
                )
            except FileNotFoundError:
                continue
            if local_path.relative_to(root).as_posix() == identity["filename"]:
                matches.append(row)

        if len(matches) > 1:
            raise ValueError(
                f"Multiple legacy FileTaint rows match input {identity['filename']!r}"
            )
        return matches[0] if matches else None


class FnInstrumentation(Base):
    __tablename__ = 'fn_instrumentation'

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    fninstr: Mapped[str] = mapped_column(Text, nullable=False)
    getfns_json: Mapped[str] = mapped_column(Text, nullable=False)


class BuildBug(Base):
    __tablename__ = 'build_bugs'

    object_id: Mapped[int] = mapped_column(BigInteger, ForeignKey('build.id'), primary_key=True)
    index: Mapped[int] = mapped_column(Integer, primary_key=True)
    value: Mapped[int] = mapped_column("value", BigInteger, ForeignKey('bug.id'))

    # Both sides explicitly back-populate the real relationships!
    build = relationship("Build", back_populates="bug_associations")
    bug = relationship("Bug", back_populates="build_associations")

def create_range(l, h):
    return Range(l, h)

def create_ast_loc(f, bl, bc, el, ec):
    return ASTLoc(f, Loc(bl, bc), Loc(el, ec))


class DuaViableByte(Base):
    __tablename__ = 'dua_viable_bytes'

    # 1. Foreign Keys
    # 'object_id' matches ODB's name for the pointer to Dua
    object_id: Mapped[int] = mapped_column(BigInteger, ForeignKey('dua.id'), primary_key=True)

    # 'value' matches ODB's name for the pointer to LabelSet
    labelset_id: Mapped[Optional[int]] = mapped_column('value', BigInteger,
                                             ForeignKey('labelset.id'),
                                             nullable=True)

    # 2. The Index Column (This is what caused your crash!)
    # We make it a primary key component or just a column.
    # ODB usually relies on the order, but let's make it a column.
    index: Mapped[int] = mapped_column(Integer, primary_key=True)

    # 3. Relationships
    # We don't need a relationship back to Dua here necessarily, but we need one to LabelSet
    labelset: Mapped["LabelSet"] = relationship("LabelSet")

    def __repr__(self):
        return f"<DuaViableByte index={self.index} ls={self.labelset_id}>"

class SortedIntArray(TypeDecorator):
    """
    Automatically sorts a list of integers before sending it to the database.
    This ensures that [2, 1] and [1, 2] are treated as the exact same set.
    """
    impl = ARRAY(Integer) # The underlying DB type is still INT[]

    def process_bind_param(self, value, dialect):
        # This runs BEFORE the data goes to SQL (both INSERT and SELECT)
        if value is not None:
            return sorted(value)
        return value

    def process_result_value(self, value, dialect):
        # This runs when data comes BACK from the database
        # (Postgres usually keeps arrays in order, but good to be safe)
        if value is not None:
            return sorted(value)
        return value

class LavaDatabase(object):
    def __init__(self, project: dict[str, Any]):
        self.project = project
        db_url = URL.create(
            drivername="postgresql+psycopg2",
            username=os.getenv("POSTGRES_USER", ""),
            password=os.getenv("POSTGRES_PASSWORD", ""),  # Assuming you have a password
            host=project['database'],  # Assuming this maps to host
            port=project['database_port'],
            database=project['db']
        )
        self.engine = create_engine(db_url)
        self.Session = sessionmaker(bind=self.engine)
        self.session = self.Session()

    def close(self):
        """Closes the session and releases the connection to the pool."""
        if self.session:
            self.session.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    # If we have over a million bugs, don't bother counting things
    def huge(self):
        return self.scoped_bugs().count() > 1000000

    def scoped_inputs(self):
        return self.session.query(FileTaint.id).filter(
            FileTaint.command == self.project['command'],
            FileTaint.architecture == self.project['qemu'], FileTaint.complete.is_(True))

    def scoped_bugs(self):
        query = self.session.query(Bug)
        triggers = self.session.query(DuaBytes.id).join(Dua, DuaBytes.dua == Dua.id).filter(
            Dua.inputfile.in_(self.scoped_inputs()))
        query = query.filter(Bug.trigger.in_(triggers))
        return query

    def uninjected(self):
        return self.scoped_bugs().filter(~Bug.builds.any())

    # returns uninjected (not yet in the build table) possibly fake bugs
    def uninjected2(self, fake, allowed_bugtypes=None):
        ret = self.uninjected().filter(Bug.trigger.in_(
            self.session.query(DuaBytes.id).join(Dua, DuaBytes.dua == Dua.id)
            .filter(Dua.fake_dua == fake)))
        if allowed_bugtypes:
            ret = ret.filter(Bug.type.in_(allowed_bugtypes))
        return ret

    def uninjected_random(self, fake, allowed_bugtypes=None):
        return self.uninjected2(fake, allowed_bugtypes).order_by(func.random())

    def uninjected_random_limit(self, allowed_bugtypes=None, count=100):
        # Fast, doesn't support fake bugs, only return IDs of allowed bugtypes
        ret = self.uninjected().options(load_only(Bug.id))
        if allowed_bugtypes:
            ret = ret.filter(Bug.type.in_(allowed_bugtypes))
        return ret.order_by(func.random()).limit(count).all()

    def uninjected_random_balance(self, fake, num_required, bug_types):
        bugs = []
        types_present = self.uninjected2(fake).with_entities(Bug.type).group_by(Bug.type)
        num_avail = 0
        for (i,) in types_present:
            if i in bug_types:
                num_avail += 1
        print("%d bugs available of allowed types" % num_avail)
        assert num_avail > 0
        num_per = max(1, num_required // num_avail)
        for (i,) in types_present:
            if i in bug_types:
                bug_query = self.uninjected_random(fake).filter(Bug.type == i)
                print("found %d bugs of type %d" % (bug_query.count(), i))
                bugs.extend(bug_query[:num_per])
        return bugs

    def next_bug_random(self, fake):
        count = self.uninjected2(fake).count()
        return self.uninjected2(fake)[random.randrange(0, count)]

# Mirrors find_bug_inj.cpp's srand(0x6c617661) ("lava"): one deterministic stream
# per process, drawn from in Bug construction order, so reruns get the same magics.
# Not bit-identical to C++ (that's glibc rand()), just the same shape and determinism.
_MAGIC_RNG = random.Random(0x6c617661)


def generate_bug_magic(rng: random.Random = _MAGIC_RNG) -> int:
    """
    Mirrors the C++ Bug constructor (lava.hxx): 4 bytes, each a letter-ish value
    (rand() % 26 + 0x60, then maybe flip case with ^ 0x20), so every byte is in
    0x40-0x79. That means it is never 0, nor any byte 0 -- which matters: the injected
    trigger is `magic == lava_get(slot)` (or data_flow[slot]), and both lava_val[] and
    data_flow[] start zeroed and clean inputs are full of zero bytes. With magic 0 a
    PTR_ADD adds v * (v == 0) == 0 (never corrupts), while REL_WRITE/RET_BUFFER/
    MALLOC_OFF_BY_ONE fire on the unmodified input.
    """
    magic = 0
    for _ in range(4):
        magic <<= 8
        magic |= rng.randrange(26) + 0x60
        magic ^= rng.getrandbits(1) << 5  # rand() & 0x20: maybe flip case
    return magic


class BugKind(IntEnum):
    BUG_PTR_ADD = 0
    BUG_RET_BUFFER = 1
    BUG_REL_WRITE = 2
    BUG_PRINTF_LEAK = 3
    BUG_MALLOC_OFF_BY_ONE = 4
    BUG_CHAFF_STACK_UNUSED = 5
    BUG_CHAFF_STACK_CONST = 6
    BUG_CHAFF_HEAP_CONST = 7
    BUG_CHAFF_DIVZERO = 8

    def __str__(self):
        return self.name

class Bug(Base):
    __tablename__ = 'bug'

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)

    # Mapped directly to columns
    trigger: Mapped[int] = mapped_column('trigger', BigInteger, ForeignKey('duabytes.id'), nullable=False)
    trigger_lval: Mapped[int] = mapped_column('trigger_lval', BigInteger, ForeignKey('sourcelval.id'), nullable=False)
    atp: Mapped[int] = mapped_column('atp', BigInteger, ForeignKey('attackpoint.id'), nullable=False)
    execution_id: Mapped[Optional[int]] = mapped_column("execution", BigInteger, ForeignKey("atp_execution.id"), nullable=True)
    execution: Mapped[Optional["AtpExecution"]] = relationship("AtpExecution")
    type: Mapped[BugKind] = mapped_column("type", Integer, nullable=False)

    max_liveness: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    magic: Mapped[int] = mapped_column(Integer, nullable=False)
    # CRITICAL: The extra_duas is a list of DuaByte Ids NOT DUA IDs!
    extra_duas: Mapped[List[int]] = mapped_column(postgresql.ARRAY(BigInteger), nullable=False)

    # --- Added for Chaff Bugs ---
    # uint32_t stackoff;
    stackoff: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    trigger_relationship: Mapped["DuaBytes"] = relationship("DuaBytes", foreign_keys=[trigger],
                                                            overlaps="trigger", viewonly=True)
    atp_relationship: Mapped["AttackPoint"] = relationship("AttackPoint", foreign_keys=[atp],
                                                           overlaps="atp", viewonly=True)
    lval_relationship: Mapped["SourceLval"] = relationship("SourceLval", foreign_keys=[trigger_lval],
                                                           viewonly=True, overlaps="trigger_lval")

    # The Real Relationship to the intermediate table
    build_associations = relationship(
        "BuildBug",
        back_populates="bug",
        cascade="all, delete-orphan"
    )

    # The Proxy so your Python code can still do `bug.builds` effortlessly
    builds = association_proxy(
        'build_associations',
        'build',
        creator=lambda _build: BuildBug(build=_build)
    )

    # --- Structural Constraint Updates ---
    __table_args__ = (
        # #pragma db index("BugUniq") unique members(type, atp, trigger, extra_duas)
        UniqueConstraint('type', 'atp', 'trigger', 'extra_duas', name='BugUniq'),
    )

    # Mirroring num_extra_duas array
    required_extra_duas_for_type = {
        BugKind.BUG_PTR_ADD: 0,
        BugKind.BUG_RET_BUFFER: 1,
        BugKind.BUG_REL_WRITE: 2,
        BugKind.BUG_PRINTF_LEAK: 0,
        BugKind.BUG_MALLOC_OFF_BY_ONE: 0,
        BugKind.BUG_CHAFF_STACK_UNUSED: 0,
        BugKind.BUG_CHAFF_STACK_CONST: 1,
        BugKind.BUG_CHAFF_HEAP_CONST: 1,
        BugKind.BUG_CHAFF_DIVZERO: 1,
    }

    def __init__(self,
                 bug_type: Union[int, BugKind],
                 trigger: Union[int, "DuaBytes"],
                 atp: Union[int, "AttackPoint"],
                 extra_duas: Union[List[int], List["DuaBytes"]],
                 max_liveness: int = 0,
                 magic: Optional[int] = None, stackoff: int = 0, **kwargs):
        """
        Mirroring C++ Constructor logic:
        Bug(Type type, const DuaBytes *trigger, uint64_t max_liveness,
            const AttackPoint *atp, std::vector<uint64_t> extra_duas)
        Like C++, the magic is generated here unless given (see generate_bug_magic).
        """
        if magic is None:
            magic = generate_bug_magic()
        resolved_bug_type = bug_type.value if isinstance(bug_type, BugKind) else bug_type
        # 1. Handle the raw IDs for ODB/Database (The 'Contract')
        # Use the trigger object to get IDs, but fall back to the objects themselves
        # if SQLAlchemy is handling the conversion.
        t_id = trigger.id if hasattr(trigger, 'id') else trigger
        a_id = atp.id if hasattr(atp, 'id') else atp

        # 2. Logic to resolve 'trigger_lval' for ODB consistency
        # We need to reach trigger -> dua -> lval
        if 'trigger_lval' in kwargs:
            resolved_lval_id = kwargs.pop('trigger_lval')
        else:
            resolved_lval_id = -1
            if hasattr(trigger, 'dua_relationship') and trigger.dua_relationship:
                dua_object = cast("Dua", cast(object, trigger.dua_relationship))
                resolved_lval_id = dua_object.lval
            elif hasattr(trigger, 'dua') and not isinstance(trigger.dua, int):
                dua_object = cast("Dua", cast(object, trigger.dua))
                resolved_lval_id = dua_object.lval

        final_extras = []
        if extra_duas:
            for item in extra_duas:
                if isinstance(item, int):
                    final_extras.append(item)
                elif hasattr(item, 'id'):
                    final_extras.append(item.id)
                else:
                    raise ValueError(f"Invalid item in extra_duas: {item}")

        # Pass everything to SQLAlchemy's internal init
        super().__init__(
            type=resolved_bug_type,
            trigger=t_id,
            trigger_lval=resolved_lval_id,
            atp=a_id,
            extra_duas=final_extras,
            stackoff=stackoff,  # Propagated to column mapping definition
            max_liveness=max_liveness,
            magic=magic,
            **kwargs
        )

    def magic_kt(self) -> int:
        """Mirrors inline uint16_t magic_kt() const"""
        return self.magic & 0xffff

    def __str__(self):
        return 'Bug[{}](type={}, trigger={}, atp={}, stackoff={})'.format(
            self.id, BugKind(self.type).name, self.trigger, self.atp, self.stackoff)

class Build(Base):
    __tablename__ = 'build'

    id : Mapped[int] = mapped_column('id', BigInteger, primary_key=True)
    compile : Mapped[bool] = mapped_column('compile', Boolean, nullable=False)
    output : Mapped[str] = mapped_column('output', Text, nullable=False)
    # Handshake 2: Map to BuildBug and explicitly name back_populates="build"
    bug_associations = relationship(
        "BuildBug",
        collection_class=ordering_list('index'),
        back_populates="build",
        cascade="all, delete-orphan"
    )

    # The proxy remains exactly as it was, safely handling append statements seamlessly
    bugs = association_proxy(
        'bug_associations',
        'bug',
        creator=lambda _bug: BuildBug(bug=_bug)
    )

class Run(Base):
    __tablename__ = 'run'

    id : Mapped[int] = mapped_column('id', BigInteger, primary_key=True)
    build : Mapped[int] = mapped_column('build', BigInteger, ForeignKey('build.id'), nullable=False)
    fuzzed : Mapped[int] = mapped_column('fuzzed', BigInteger, ForeignKey('bug.id'), nullable=True)
    exitcode : Mapped[int] = mapped_column('exitcode', Integer, nullable=False)
    output : Mapped[str] = mapped_column('output', Text, nullable=False)
    success : Mapped[bool] = mapped_column('success', Boolean, nullable=False)
    validated : Mapped[bool] = mapped_column('validated', Boolean, nullable=False)

    build_relationship : Mapped["Build"] = relationship("Build", overlaps="build")
    fuzzed_relationship : Mapped["Bug"] = relationship("Bug", overlaps="fuzzed")

@dataclass(frozen=True, order=True)
class Loc:
    line: int
    column: int

    def __str__(self):
        return f"{self.line}:{self.column}"


@dataclass(frozen=True, order=True)
class ASTLoc:
    filename: str
    begin : Loc
    end : Loc

    def __composite_values__(self):
        return (
            self.filename,
            self.begin.line,
            self.begin.column,
            self.end.line,
            self.end.column
        )

    @classmethod
    def from_serialized(cls, serialized_str: str):
        """
        Parses string format: filename:start_line:start_col:end_line:end_col
        Example: "src/main.c:10:5:10:20"
        Args:
            serialized_str: The serialized ASTLoc string.
        Returns:
            An ASTLoc instance.
        """
        parts = serialized_str.split(':')

        # Safety check: ensure we have at least 5 parts
        # (Filename might contain colons, so we handle that below)
        if len(parts) < 5:
            raise ValueError(f"Invalid serialized ASTLoc: {serialized_str}")

        # Parse the coordinates
        begin_line, begin_col = int(parts[0]), int(parts[1])
        end_line, end_col = int(parts[2]), int(parts[3])
        filename = parts[4]

        return ASTLoc(
            filename=filename,
            begin=Loc(begin_line, begin_col),
            end=Loc(end_line, end_col)
        )

@dataclass(frozen=True, order=True)
class Range:
    low: int
    high: int

    # Logic methods work fine here
    def size(self) -> int:
        return self.high - self.low

    def empty(self) -> bool:
        return self.high <= self.low

    # Required for SQLAlchemy to read the object back from the DB
    def __composite_values__(self):
        return self.low, self.high

    # Optional: Logic for comparing Ranges (useful for your bug finding)
    def __eq__(self, other):
        return isinstance(other, Range) and self.low == other.low and self.high == other.high


class SourceLval(Base):
    __tablename__ = 'sourcelval'

    # 1. Primary Key
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)

    # 2. Explicitly Define the Composite Columns
    # This mirrors exactly what we did for AttackPoint.
    # We prefix columns with "loc_" to keep the DB clean.
    _f:  Mapped[str] = mapped_column("loc_filename", Text, nullable=False)
    _bl: Mapped[int] = mapped_column("loc_begin_line", Integer, nullable=False)
    _bc: Mapped[int] = mapped_column("loc_begin_column", Integer, nullable=False)
    _el: Mapped[int] = mapped_column("loc_end_line", Integer, nullable=False)
    _ec: Mapped[int] = mapped_column("loc_end_column", Integer, nullable=False)

    # 3. Map them to the ASTLoc Object
    # Using the same helper function 'create_ast_loc' from before
    loc: Mapped[ASTLoc] = composite(create_ast_loc, _f, _bl, _bc, _el, _ec)

    # 4. Other Columns
    ast_name: Mapped[str] = mapped_column(Text, nullable=False)

    def __str__(self):
        return f"LVAL[{self.id}](loc={self.loc}, node={self.ast_name})"

    def __repr__(self):
        return self.__str__()


class LabelSet(Base):
    __tablename__ = 'labelset'

    # 1. Primary Key
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)

    # 2. Data Columns
    ptr: Mapped[int] = mapped_column(BigInteger, nullable=False)
    # Input identity is the FileTaint primary key.
    inputfile: Mapped[int] = mapped_column(BigInteger, ForeignKey("filetaint.id"), nullable=False)
    file_taint: Mapped["FileTaint"] = relationship("FileTaint", foreign_keys=[inputfile])

    # 3. Array Column (Using your SortedIntArray type)
    labels: Mapped[List[int]] = mapped_column(SortedIntArray, nullable=False)

    # 4. Unique Constraint (Matches C++ #pragma db index("LabelSetUniq"))
    __table_args__ = (
        UniqueConstraint('ptr', 'inputfile', name='LabelSetUniq'),
    )

    def __repr__(self):
        return f"LabelSet(ptr={self.ptr}, labels={self.labels})"

class Dua(Base):
    __tablename__ = 'dua'

    # 1. Primary Key
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)

    # 2. Foreign Key (Column name is 'lval' to match C++ ODB default)
    lval: Mapped[int] = mapped_column('lval', BigInteger, ForeignKey('sourcelval.id'), nullable=False)

    # 3. Vectors / Arrays
    _viable_bytes_assoc: Mapped[List["DuaViableByte"]] = relationship(
        "DuaViableByte",
        order_by="DuaViableByte.index",
        cascade="all, delete-orphan"
    )

    # 1. Pure Python property: Bulletproof for your bug injection scripts
    @property
    def viable_bytes(self):
        """Reconstructs the ordered list from the association table,
        matching C++ ODB vector indexes exactly at runtime."""
        if not self._viable_bytes_assoc:
            return []

        max_idx = max(assoc.index for assoc in self._viable_bytes_assoc)
        result = [None] * (max_idx + 1)

        for assoc in self._viable_bytes_assoc:
            result[assoc.index] = assoc.labelset
        return result

    @viable_bytes.setter
    def viable_bytes(self, labelsets):
        self._viable_bytes_assoc.clear()
        if not labelsets:
            return

        for i, ls in enumerate(labelsets):
            assoc = DuaViableByte(index=i, labelset=ls)
            self._viable_bytes_assoc.append(assoc)

    byte_tcn: Mapped[List[int]] = mapped_column(postgresql.ARRAY(Integer), nullable=False)
    all_labels: Mapped[List[int]] = mapped_column(postgresql.ARRAY(Integer), nullable=False)

    # Input identity is the FileTaint primary key.
    inputfile: Mapped[int] = mapped_column(BigInteger, ForeignKey("filetaint.id"), nullable=False)
    max_tcn: Mapped[int] = mapped_column(Integer, nullable=False)
    max_cardinality: Mapped[int] = mapped_column(Integer, nullable=False)
    instr: Mapped[int] = mapped_column(BigInteger, nullable=False)
    fake_dua: Mapped[bool] = mapped_column(Boolean, nullable=False)

    file_taint: Mapped["FileTaint"] = relationship(
        "FileTaint", primaryjoin="Dua.inputfile == FileTaint.id",
        foreign_keys=[inputfile], viewonly=True)

    lval_relationship: Mapped["SourceLval"] = relationship("SourceLval",
                                                           viewonly=True,
                                                           overlaps="lval")

    # --- Added for Chaff Bugs ---
    # uint64_t trace_index;
    trace_index: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    # OPTIONAL BOOTSTRAPPING FOR PYTHON:
    # This allows you to do `my_dua.source_trace` directly in Python to grab the
    # matched SourceTrace row, matching on `SourceTrace.index` instead of its primary key ID.
    source_trace_relationship: Mapped["SourceTrace"] = relationship(
        "SourceTrace",
        primaryjoin="and_(Dua.trace_index == SourceTrace.index, Dua.inputfile == SourceTrace.file_taint_id)",
        foreign_keys=[trace_index, inputfile],
        viewonly=True,  # viewonly ensures Python doesn't try to alter C++ tables automatically
    )

    death_instr: Mapped[int] = mapped_column(BigInteger, nullable=True)
    length: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)

    __table_args__ = (
        UniqueConstraint(
            'lval',
            'inputfile',
            'instr',
            'fake_dua',
            name='DuaUniq'
        ),
    )

    def __str__(self):
        if self.viable_bytes:
            inner_elements = ", ".join(
                f"{{{0 if ls is None else ls.ptr}}}"
                for ls in self.viable_bytes
            )
            viable_bytes_str = f"[{inner_elements}]"
        else:
            viable_bytes_str = "[{}]"

        # Change {self.lval} to {self.lval_relationship} to mirror *dua.lval dereference in C++
        return f"DUA [{self.inputfile}][{self.lval_relationship},{viable_bytes_str},{self.max_tcn},{self.max_cardinality},{self.instr},{'fake' if self.fake_dua else 'real'}]"

    def __lt__(self, other):
        if not isinstance(other, Dua):
            return NotImplemented
        return (self.lval, self.inputfile, self.instr, self.fake_dua) < \
            (other.lval, other.inputfile, other.instr, other.fake_dua)

class DuaBytes(Base):
    __tablename__ = 'duabytes'

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    dua: Mapped[int] = mapped_column('dua', BigInteger, ForeignKey('dua.id'), nullable=False)

    # Composite Range Columns
    _low: Mapped[int] = mapped_column("selected_low", Integer, nullable=False)
    _high: Mapped[int] = mapped_column("selected_high", Integer, nullable=False)
    selected: Mapped[Range] = composite(create_range, _low, _high)

    all_labels: Mapped[List[int]] = mapped_column(
                                    postgresql.ARRAY(Integer),
                                    nullable=False,
                                    default=list,
                                    server_default='{}')

    # Relationship
    dua_relationship: Mapped[Dua] = relationship("Dua", viewonly=True, overlaps="dua")

    # Mirroring the C++ Index: unique members(dua, selected)
    __table_args__ = (
        UniqueConstraint('dua', 'selected_low', 'selected_high', name='DuaBytesUniq'),
    )

    def __init__(self, dua: Union[Dua, int], selected : Range, **kwargs):
        """
        Mirroring the C++ Constructor:
        DuaBytes(const Dua *dua, Range selected)
        """
        if isinstance(dua, int):
            super().__init__(dua=dua, selected=selected, **kwargs)
            return

        # Standard initialization
        super().__init__(dua=dua, selected=selected, **kwargs)

        if dua and selected:
            # Mirror the C++ Asserts
            assert selected.low <= selected.high
            # In Python, we assume dua.viable_bytes is a list of LabelSet objects
            assert selected.high <= len(dua.viable_bytes)

            # Mirror the C++ loop and merge_into logic
            # We use a set for unique labels, then sort it to match 'SortedIntArray' expectations
            labels_set = set()
            for ls in dua.viable_bytes[selected.low:selected.high]:
                if ls and ls.labels:
                    labels_set.update(ls.labels)

            self.all_labels = sorted(list(labels_set))

    def __str__(self):
        # Using .getattr or checking if relationship is loaded to avoid LazyLoad errors in logs
        dua_info = f"DUA[{self.dua}]"
        if self.dua and self.dua_relationship.lval:
            dua_info = '{}:{}:{}'.format(
                self.dua_relationship.lval_relationship.loc.filename,
                self.dua_relationship.lval_relationship.loc.begin.line,
                self.dua_relationship.lval_relationship.loc.end.line,
            )

        return 'DUABytes[{}][{}:{}](labels={})'.format(
            dua_info, self.selected.low, self.selected.high, self.all_labels
        )

class AtpKind(IntEnum):
    FUNCTION_ARG = 0
    POINTER_READ = 1
    POINTER_WRITE = 2
    QUERY_POINT = 3
    PRINTF_LEAK = 4
    MALLOC_OFF_BY_ONE = 5

    def __str__(self):
        return f"ATP_{self.name}"


class CallTrace(Base):
    __tablename__ = 'calltrace'
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    caller: Mapped[str] = mapped_column("caller", Text, nullable=False)
    file: Mapped[str] = mapped_column("file", Text, nullable=False)
    # Enforce Uniqueness at the Database Level
    # This is critical once we start passing lots of files via concolic execution, expect lots of duplicates.
    __table_args__ = (
        UniqueConstraint(
            'caller', 'file',
            name='_calltrace_unique_constraint'
        ),
    )

    def __lt__(self, other):
        """
        Mirrors C++ operator<:
        """
        if not isinstance(other, CallTrace):
            return NotImplemented

        # We use lval_id directly (the Foreign Key ID) as it is much faster
        # than triggering a lazy load for the full SourceLval object.
        return (self.caller, self.file) < (other.caller, other.file)


class SourceTrace(Base):
    __tablename__ = 'sourcetrace'

    # #pragma db id auto
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)

    # #pragma db not_null
    file_taint_id: Mapped[int] = mapped_column("file_taint", BigInteger, ForeignKey("filetaint.id"), nullable=False)
    file_taint = relationship("FileTaint")
    index: Mapped[int] = mapped_column(BigInteger, nullable=False)

    # #pragma db not_null ASTLoc loc
    # Define the ACTUAL Database Columns for composite mapping
    _f: Mapped[str] = mapped_column("loc_filename", Text, nullable=False)
    _bl: Mapped[int] = mapped_column("loc_begin_line", Integer, nullable=False)
    _bc: Mapped[int] = mapped_column("loc_begin_column", Integer, nullable=False)
    _el: Mapped[int] = mapped_column("loc_end_line", Integer, nullable=False)
    _ec: Mapped[int] = mapped_column("loc_end_column", Integer, nullable=False)

    # Map them to the ASTLoc Object using your helper function
    loc: Mapped[ASTLoc] = composite(create_ast_loc, _f, _bl, _bc, _el, _ec)

    # #pragma db index("SourceTraceUniq") unique members(index)
    __table_args__ = (
        UniqueConstraint('file_taint', 'index', name='SourceTraceUniq'),
    )

    def __lt__(self, other):
        if not isinstance(other, SourceTrace):
            return NotImplemented
        return (self.file_taint_id, self.index) < (other.file_taint_id, other.index)

    def __repr__(self):
        return f"<SourceTrace id={self.id} index={self.index} loc={self.loc}>"


class AttackPoint(Base):
    __tablename__ = 'attackpoint'

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)

    # --- 1. Define the ACTUAL Database Columns ---
    # These hold the raw data. We prefix them with "loc_" to namespace them.
    _f: Mapped[str] = mapped_column("loc_filename", Text)
    _bl: Mapped[int] = mapped_column("loc_begin_line", Integer, nullable=False)
    _bc: Mapped[int] = mapped_column("loc_begin_column", Integer, nullable=False)
    _el: Mapped[int] = mapped_column("loc_end_line", Integer, nullable=False)
    _ec: Mapped[int] = mapped_column("loc_end_column", Integer, nullable=False)

    # --- 2. Define the Composite Bridge ---
    # This maps the 5 columns above into your ASTLoc class.
    loc: Mapped[ASTLoc] = composite(create_ast_loc, _f, _bl, _bc, _el, _ec)
    type: Mapped[AtpKind] = mapped_column("type", Integer, nullable=False)

    def __str__(self):
        return f'ATP[{self.id}](loc={self.loc.filename}:{self.loc.begin.line}, type={AtpKind(self.type).name})'

    __table_args__ = (
        UniqueConstraint('loc_filename', 'loc_begin_line', 'loc_begin_column',
                         'loc_end_line', 'loc_end_column', 'type', name='AttackPointUniq'),
    )

class AtpExecution(Base):
    """Tracks WHEN an attack point was actually hit during the trace."""
    __tablename__ = 'atp_execution'  # Nicer snake_case table name

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)

    # Force the Postgres column name to be 'atp' to perfectly match C++ ODB
    atp_id: Mapped[int] = mapped_column("atp", BigInteger, ForeignKey('attackpoint.id'), nullable=False)

    # Input identity is the FileTaint primary key.
    inputfile: Mapped[int] = mapped_column(BigInteger, ForeignKey("filetaint.id"), nullable=False)
    input: Mapped["FileTaint"] = relationship("FileTaint", foreign_keys=[inputfile])
    instr: Mapped[int] = mapped_column(BigInteger, nullable=False)
    pid: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tid: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    calltrace: Mapped[List[int]] = mapped_column(postgresql.ARRAY(BigInteger), nullable=False, default=list)
    trace_index: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    stack_offset: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)

    @property
    def ctrace(self):
        return self.calltrace

    __table_args__ = (
        UniqueConstraint('atp', 'inputfile', 'instr', name='AtpExecutionUniq'),
    )

    atp = relationship("AttackPoint", backref="executions")

    def __str__(self):
        return f"AtpExecution[{self.inputfile} @ instr={self.instr}] -> ATP ID: {self.atp_id}"

    def __repr__(self):
        return self.__str__()

class LivenessDelta(Base):
    """Absolute label counts changed since the preceding saved checkpoint."""
    __tablename__ = 'liveness_delta'
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    # Input identity is the FileTaint primary key.
    inputfile: Mapped[int] = mapped_column(BigInteger, ForeignKey("filetaint.id"), nullable=False)
    input: Mapped["FileTaint"] = relationship("FileTaint", foreign_keys=[inputfile])
    label: Mapped[int] = mapped_column(Integer, nullable=False)

    atp_instr: Mapped[int] = mapped_column(BigInteger, nullable=False)

    liveness_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)

    __table_args__ = (
        UniqueConstraint('inputfile', 'label', 'atp_instr', name='LivenessDeltaUniq'),
        Index('LivenessDeltaTimeline', 'inputfile', 'atp_instr', 'id'),
    )

def dump_table(title: str, rows: list, attributes: list):
    """attributes: attribute names, or (label, getter) pairs for computed columns,
    e.g. to print a foreign key's resolved row instead of its insertion-order id."""
    print(f"\n==================================================")
    print(f"=== {title} (Row Count: {len(rows)}) ===")
    print(f"==================================================")
    for idx, row in enumerate(rows):
        print(f"  [{idx}] Row Instance Entry:")
        for attr in attributes:
            getter = None
            if isinstance(attr, tuple):
                attr, getter = attr
            if getter is not None or hasattr(row, attr):
                val = getter(row) if getter is not None else getattr(row, attr)

                # Track list inner types cleanly for your surgical debugging verification
                if isinstance(val, list):
                    inner_type = f"list of {type(val[0]).__name__}" if val else "empty list"
                    # Limit output size to prevent terminal buffer spam on giant label lists
                    display_val = val if len(val) <= 12 else f"{val[:10]}... (+{len(val) - 10} more)"
                    # FIX: Coerce the array token to a string BEFORE passing alignment modifiers
                    str_val = str(display_val)
                else:
                    inner_type = type(val).__name__
                    str_val = str(val)

                print(f"    - {attr:<16}: {str_val:<55} | Type: {inner_type}")
            else:
                print(f"    - {attr:<16}: [NOT FOUND ON OBJECT VALUE]")

def _fmt_loc(loc) -> str:
    return f"{loc.filename}:{loc.begin.line}:{loc.begin.column}:{loc.end.line}:{loc.end.column}"


def print_bug_stats(project_data: dict, debug: bool = False, all_targets: bool = False):
    """
    Examines and prints the complete structural contents of all mined elements
    in a deterministic order, safely handling any nested database sequences.

    Rows are sorted by their unique-index members (lava.hxx) and foreign keys are
    printed as the row they point to, never as raw ids: ids depend on insertion
    order, so they only line up between a C++ and a Python run by luck, which
    stops holding on bigger, more-branching targets.
    """
    with LavaDatabase(project_data) as db:
        inputs = db.scoped_inputs()
        def query(model):
            rows = db.session.query(model)
            if all_targets:
                return rows
            if model is SourceLval:
                return rows.filter(SourceLval.id.in_(
                    db.session.query(Dua.lval).filter(Dua.inputfile.in_(inputs))))
            if model is AttackPoint:
                return rows.filter(AttackPoint.id.in_(
                    db.session.query(AtpExecution.atp_id).filter(AtpExecution.inputfile.in_(inputs))))
            if model is CallTrace:
                return rows.filter(CallTrace.id.in_(
                    db.session.query(func.unnest(AtpExecution.calltrace)).filter(
                        AtpExecution.inputfile.in_(inputs))))
            return rows.filter(model.inputfile.in_(inputs))

        # 1. SourceLvals (SourceLvalUniq: loc, ast_name)
        try:
            source_lvals = query(SourceLval).order_by(
                SourceLval._f, SourceLval._bl, SourceLval._bc, SourceLval._el, SourceLval._ec,
                SourceLval.ast_name).all()
        except Exception:
            source_lvals = query(SourceLval).all()
        if debug:
            dump_table("SOURCE LVALS", source_lvals, ['ast_name', 'loc'])
        else:
            print("source_lvals:", len(source_lvals))

        # 2. LabelSets (LabelSetUniq: ptr, inputfile -- ptr alone ties across inputs)
        try:
            label_sets = query(LabelSet).order_by(LabelSet.inputfile, LabelSet.ptr).all()
        except Exception:
            label_sets = query(LabelSet).all()
        if debug:
            dump_table("LABEL SETS", label_sets, ['ptr', 'inputfile', 'labels'])
        else:
            print("label_sets:", len(label_sets))

        # 3. Static attack points (unique: loc, type)
        try:
            attack_points = query(AttackPoint).order_by(
                AttackPoint._f, AttackPoint._bl, AttackPoint._bc, AttackPoint._el, AttackPoint._ec,
                AttackPoint.type).all()
        except Exception:
            attack_points = query(AttackPoint).all()
        if debug:
            dump_table("ATTACK POINTS", attack_points, ['type', 'loc'])
        else:
            print("attack_points:", len(attack_points))

        # 4. DUAs (DuaUniq: lval, inputfile, instr, fake_dua), instr first so the
        # dump still reads in trace order
        try:
            duas = query(Dua).join(SourceLval, Dua.lval == SourceLval.id).options(
                joinedload(Dua.lval_relationship)).order_by(
                Dua.instr, Dua.inputfile,
                SourceLval._f, SourceLval._bl, SourceLval._bc, SourceLval._el, SourceLval._ec,
                SourceLval.ast_name, Dua.fake_dua).all()
        except Exception:
            duas = query(Dua).all()

        if debug:
            dump_table("DUAs (Dead Uncomplicated Available)", duas, [
                ('lval', lambda d: f"{_fmt_loc(d.lval_relationship.loc)} {d.lval_relationship.ast_name}"),
                'instr', 'fake_dua', 'inputfile', 'length',
                'max_tcn', 'max_cardinality', 'all_labels', 'byte_tcn', 'viable_bytes', 'trace_index', 'death_instr'])
        else:
            print("duas:", len(duas))

        # 5. CallTrace (unique: caller, source file)
        try:
            call_traces = query(CallTrace).order_by(CallTrace.caller, CallTrace.file).all()
        except Exception:
            call_traces = query(CallTrace).all()

        if debug:
            dump_table("CallTrace", call_traces, ['caller', 'file'])
        else:
            print("call traces:", len(call_traces))

        # 6. Count Attack Point Execution
        #try:
        #    attack_point_executions = query(AtpExecution).order_by(AtpExecution.id).all()
        #except Exception:
        #    attack_point_executions = query(AtpExecution).all()
        #if debug:
        #    dump_table("ATTACK POINT EXECUTIONS", attack_point_executions, ['id', 'atp', 'inputfile', 'instr', 'pid', 'tid'])
        #else:
        #    print("attack_point execution:", len(attack_point_executions))



def _bug_atp_key(bug: Bug) -> tuple:
    """Resolve a Bug's atp to its real-world identity (source loc + type) instead
    of the raw auto-increment id. IDs only happen to line up between a C++ run and
    a Python run because both populate a freshly-wiped DB in the same order --
    that's not guaranteed on a bigger/more-branching project, where an id-based
    diff would flag two runs' identical bugs as mismatched just because they were
    discovered in a different order."""
    atp = bug.atp_relationship
    loc = atp.loc
    return loc.filename, loc.begin.line, loc.begin.column, loc.end.line, loc.end.column, atp.type


def _bug_lval_key(bug: Bug) -> tuple:
    """Same idea as _bug_atp_key, for the trigger's source lval (loc + ast_name)."""
    lval = bug.lval_relationship
    loc = lval.loc
    return loc.filename, loc.begin.line, loc.begin.column, loc.end.line, loc.end.column, lval.ast_name


def _bug_trigger_key(bug: Bug) -> tuple:
    """Same idea as _bug_atp_key, for the trigger DuaBytes: DuaBytesUniq (dua,
    selected) with the dua resolved to DuaUniq minus lval (already in _bug_lval_key)."""
    trigger = bug.trigger_relationship
    dua = trigger.dua_relationship
    return dua.inputfile, dua.instr, dua.fake_dua, trigger.selected.low, trigger.selected.high


def _dua_str(dua: Dua, with_lval: bool) -> str:
    """DuaUniq (lval, inputfile, instr, fake_dua) as one line. The rest of the Dua
    (max_tcn, liveness, ...) is already covered by the Phase I DUA dump."""
    s = f"instr={dua.instr} {'fake' if dua.fake_dua else 'real'} input={dua.inputfile}"
    if with_lval:
        loc = dua.lval_relationship.loc
        s = (f"{loc.filename}:{loc.begin.line}:{loc.begin.column}:{loc.end.line}:{loc.end.column} "
             f"{dua.lval_relationship.ast_name} {s}")
    return s


def _dump_bugs(bugs: list[Bug], extras_by_id: Dict[int, DuaBytes]):
    print(f"\n==================================================")
    print(f"=== BUGS (Row Count: {len(bugs)}) ===")
    print(f"==================================================")
    for idx, bug in enumerate(bugs):
        a = _bug_atp_key(bug)
        t = _bug_lval_key(bug)
        atp_str = f"{a[0]}:{a[1]}:{a[2]}:{a[3]}:{a[4]} [{AtpKind(a[5]).name}]"
        trig_str = f"{t[0]}:{t[1]}:{t[2]}:{t[3]}:{t[4]} {t[5]}"
        trigger = bug.trigger_relationship
        # The trigger's lval is trigger_lval above, so it isn't repeated here.
        trig_dua_str = _dua_str(trigger.dua_relationship, with_lval=False)
        trig_bytes_str = f"[{trigger.selected.low}, {trigger.selected.high})"
        print(f"  [{idx}] Row Instance Entry:")
        print(f"    - {'type':<16}: {BugKind(bug.type).name:<55} | Type: BugKind")
        print(f"    - {'atp':<16}: {atp_str:<55} | Type: AttackPoint")
        print(f"    - {'trigger_lval':<16}: {trig_str:<55} | Type: SourceLval")
        print(f"    - {'trigger_dua':<16}: {trig_dua_str:<55} | Type: Dua")
        print(f"    - {'trigger_bytes':<16}: {trig_bytes_str:<55} | Type: DuaBytes")
        print(f"    - {'max_liveness':<16}: {str(bug.max_liveness):<55} | Type: int")
        print(f"    - {'stackoff':<16}: {str(bug.stackoff):<55} | Type: int")
        # Should always equal NUM_EXTRA_DUAS[bug.type].
        print(f"    - {'num_extra_duas':<16}: {str(len(bug.extra_duas)):<55} | Type: int")
        # extra_duas holds DuaBytes ids (insertion-order dependent), so print what
        # each points to. Stored order is kept: for chaff bugs the position maps to
        # a lava_set_extra slot, so a reordering is a real divergence.
        for i, extra_id in enumerate(bug.extra_duas):
            extra = extras_by_id.get(extra_id)
            if extra is None:
                print(f"    - {f'extra_dua[{i}]':<16}: <missing DuaBytes>")
                continue
            extra_dua_str = _dua_str(extra.dua_relationship, with_lval=True)
            extra_bytes_str = f"[{extra.selected.low}, {extra.selected.high})"
            print(f"    - {f'extra_dua[{i}]':<16}: {extra_dua_str:<55} | Type: Dua")
            print(f"    - {f'extra_bytes[{i}]':<16}: {extra_bytes_str:<55} | Type: DuaBytes")


def print_phase2_stats(project_data: dict, debug: bool = False, all_targets: bool = False):
    """
    Dumps the entities specifically created/managed around Phase II.
    The DuaBytes table isn't dumped on its own: it also holds rows for candidates
    that were rejected before becoming bugs, which never affect injection. Each
    bug's trigger and extra DuaBytes are printed inline instead.
    """
    with LavaDatabase(project_data) as db:
        bugs_query = db.session.query(Bug) if all_targets else db.scoped_bugs()
        if debug:
            bugs = bugs_query.options(
                joinedload(Bug.atp_relationship),
                joinedload(Bug.lval_relationship),
                joinedload(Bug.trigger_relationship).joinedload(DuaBytes.dua_relationship),
            ).all()
            # Sort by resolved semantic identity (see _bug_atp_key/_bug_lval_key),
            # not raw ids, so the printed order -- and any diff against it -- is
            # stable across separately-populated databases. The trigger's content
            # breaks ties: BugUniq is (type, atp, trigger, extra_duas), so two bugs
            # can legally share (type, atp, trigger_lval) with different trigger bytes.
            extra_ids = {i for b in bugs for i in b.extra_duas}
            extras_by_id: Dict[int, DuaBytes] = {
                x.id: x for x in db.session.query(DuaBytes).options(
                    joinedload(DuaBytes.dua_relationship).joinedload(Dua.lval_relationship)
                ).filter(DuaBytes.id.in_(extra_ids))
            } if extra_ids else {}
            def extra_key(extra_id):
                extra = extras_by_id.get(extra_id)
                if extra is None:
                    return (False,)
                return (True, _dua_str(extra.dua_relationship, with_lval=True),
                        extra.selected.low, extra.selected.high)

            bugs.sort(key=lambda b: (b.type, _bug_atp_key(b), _bug_lval_key(b),
                                     _bug_trigger_key(b), b.max_liveness, b.stackoff,
                                     tuple(extra_key(i) for i in b.extra_duas)))
            _dump_bugs(bugs, extras_by_id)
        else:
            print("bugs:", bugs_query.count())

        print("Count\tBug Num\tName")
        for kind in BugKind:
            n = bugs_query.filter(Bug.type == kind).count()
            print("%d\t%d\t%s" % (n, kind.value, kind.name))
        print("total bug:", bugs_query.count())


def dump_tables(project_data: dict, phase: str = "all", all_targets: bool = False):
    """Print the existing Phase I/II diagnostic views without running mining.

    These are semantic views, not a complete or lossless database export.
    """
    if phase not in {"all", "1", "2"}:
        raise ValueError(f"Unknown dump phase: {phase}")
    if phase in {"all", "1"}:
        print_bug_stats(project_data, debug=True, all_targets=all_targets)
    if phase in {"all", "2"}:
        print_phase2_stats(project_data, debug=True, all_targets=all_targets)


def main():
    import argparse
    from pyroclastic.utils.vars import parse_vars

    parser = argparse.ArgumentParser(description="Dump LAVA database diagnostics for comparison.")
    parser.add_argument("--project", "-p", required=True, help="LAVA project name (uses host.json)")
    parser.add_argument("--phase", choices=("all", "1", "2"), default="all",
                        help="Dump both phases (default), taint entities (1), or bugs (2)")
    parser.add_argument("--database", help="Override the resolved database name for saved runs")
    parser.add_argument("--all-targets", action="store_true",
                        help="Include every architecture and command in database diagnostics")
    args = parser.parse_args()
    project = parse_vars(args.project)
    if args.database:
        project["db"] = args.database
    dump_tables(project, args.phase, all_targets=args.all_targets)


if __name__ == "__main__":
    main()
