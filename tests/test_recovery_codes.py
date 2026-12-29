import re
import uuid

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from models import Base, RecoveryCode, User, UserRole
from services import recovery_codes as rc

CODE_RE = re.compile(r"^[A-HJKMNP-Z2-9]{5}-[A-HJKMNP-Z2-9]{5}$")


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    with sessionmaker(engine, expire_on_commit=False)() as session:
        yield session
    engine.dispose()


def _user(db, email):
    user = User(name="U", email=email, password_hash="h", role=UserRole.owner)
    db.add(user)
    db.flush()
    return user.id


def test_generate_codes_format_and_uniqueness():
    codes = rc.generate_codes()
    assert len(codes) == 10
    assert len(set(codes)) == 10
    assert all(CODE_RE.match(c) for c in codes)


def test_normalize_code():
    assert rc.normalize_code("abcde-fgh jk") == "ABCDEFGHJK"


def test_hash_code_is_stable_hex_and_ignores_formatting():
    h = rc.hash_code("abcde-fghjk")
    assert re.fullmatch(r"[0-9a-f]{64}", h)
    assert h == rc.hash_code("ABCDEFGHJK")
    assert "ABCDEFGHJK" not in h


def test_consume_code_once_only(db):
    uid = _user(db, "a@x.io")
    codes = rc.replace_codes(db, uid)
    db.commit()
    assert rc.consume_code(db, uid, codes[0]) is True
    db.commit()
    assert rc.consume_code(db, uid, codes[0]) is False


def test_consume_code_other_user_rejected(db):
    a = _user(db, "a@x.io")
    b = _user(db, "b@x.io")
    codes = rc.replace_codes(db, a)
    db.commit()
    assert rc.consume_code(db, b, codes[0]) is False
    assert rc.remaining_count(db, a) == 10


def test_consume_code_accepts_lowercase_and_dashes(db):
    uid = _user(db, "a@x.io")
    codes = rc.replace_codes(db, uid)
    db.commit()
    assert rc.consume_code(db, uid, codes[0].lower().replace("-", " ")) is True


def test_consume_code_rejects_garbage(db):
    uid = _user(db, "a@x.io")
    rc.replace_codes(db, uid)
    db.commit()
    assert rc.consume_code(db, uid, "") is False
    assert rc.consume_code(db, uid, "not-a-code") is False


def test_replace_codes_invalidates_previous(db):
    uid = _user(db, "a@x.io")
    old = rc.replace_codes(db, uid)
    db.commit()
    new = rc.replace_codes(db, uid)
    db.commit()
    assert all(rc.consume_code(db, uid, c) is False for c in old)
    assert rc.consume_code(db, uid, new[0]) is True
    assert rc.remaining_count(db, uid) == 9


def test_rows_store_hashes_only(db):
    uid = _user(db, "a@x.io")
    codes = rc.replace_codes(db, uid)
    db.commit()
    hashes = set(db.scalars(select(RecoveryCode.code_hash)).all())
    assert hashes == {rc.hash_code(c) for c in codes}
    plain = set(codes) | {rc.normalize_code(c) for c in codes}
    assert not hashes & plain


def test_remaining_and_ever_generated(db):
    uid = _user(db, "a@x.io")
    assert rc.remaining_count(db, uid) == 0
    assert rc.ever_generated(db, uid) is False
    codes = rc.replace_codes(db, uid)
    db.commit()
    assert rc.ever_generated(db, uid) is True
    assert rc.remaining_count(db, uid) == 10
    rc.consume_code(db, uid, codes[0])
    db.commit()
    assert rc.remaining_count(db, uid) == 9
    assert rc.ever_generated(db, uid) is True
    assert rc.remaining_count(db, uuid.uuid4()) == 0
