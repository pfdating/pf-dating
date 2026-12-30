import math
import os
import pathlib
import re
import secrets
from datetime import date, datetime, timedelta, timezone
from typing import Literal, Optional

import bcrypt
import jwt
import pymysql
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

# -------------------------------------------------------------------------
# Config (set real secrets via environment variables before public deploy)
# -------------------------------------------------------------------------
DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
DB_PORT = int(os.getenv("DB_PORT", "3306"))
DB_USER = os.getenv("DB_USER", "root")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")
DB_NAME = os.getenv("DB_NAME", "pf_dating")

JWT_SECRET = os.getenv("JWT_SECRET", "dev-change-this-secret-before-deploying")
JWT_ALGO = "HS256"
JWT_EXPIRE_HOURS = 24
DEV_MODE = os.getenv("DEV_MODE", "true").lower() == "true"

CITY_COORDS = {
    "Kaohsiung (Sanmin)":  (22.6462, 120.3210),
    "Kaohsiung (Yanchao)": (22.7712, 120.4024),
    "Kaohsiung (Zuoying)": (22.6889, 120.3045),
    "Kaohsiung (Lingya)":  (22.6203, 120.3283),
    "Kaohsiung (Gushan)":  (22.6540, 120.2784),
    "Tainan (East)":       (22.9896, 120.2248),
    "Taichung (West)":     (24.1422, 120.6650),
    "Taipei (Daan)":       (25.0268, 121.5436),
}

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PENDING_CODES: dict[str, dict] = {}  # Swap for Redis / DB table + SMTP in production

app = FastAPI(title="PF Dating API", version="1.0.0")

allowed_origins = [
    "https://pfdating.github.io",
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://127.0.0.1:5500",
    "http://localhost:5500",
]
extra_origin = os.getenv("FRONTEND_ORIGIN")
if extra_origin:
    allowed_origins.append(extra_origin)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

bearer_scheme = HTTPBearer(auto_error=False)

# -------------------------------------------------------------------------
# Database & Utility Helpers
# -------------------------------------------------------------------------
def get_conn():
    return pymysql.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME,
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=False,
        init_command="SET time_zone = '+00:00'",
    )

def iso_utc(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")

def calc_age(bday: date) -> int:
    today = datetime.now(timezone.utc).date()
    return today.year - bday.year - ((today.month, today.day) < (bday.month, bday.day))

def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2) ** 2
    )
    return r * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))

def hash_pw(raw: str) -> str:
    return bcrypt.hashpw(raw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def verify_pw(raw: str, stored: str) -> bool:
    try:
        return bcrypt.checkpw(raw.encode("utf-8"), stored.encode("utf-8"))
    except ValueError:
        return False

def make_token(user_id: int, role: str) -> str:
    payload = {
        "sub": str(user_id),
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRE_HOURS),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)

def expire_sweep(cur):
    cur.execute(
        "UPDATE Matches SET Status = 'EXPIRED' WHERE Status = 'PENDING' AND ExpireTime <= NOW()"
    )

def serialize_private_user(u: dict, interest_ids: list[int]) -> dict:
    return {
        "user_id": u["UserID"],
        "email": u["Email"],
        "first_name": u["FirstName"],
        "last_name": u["LastName"],
        "gender": u["Gender"],
        "birthday": u["Birthday"].isoformat(),
        "age": calc_age(u["Birthday"]),
        "city": u["City"],
        "bio": u["Bio"],
        "intent": u["Intent"],
        "min_age": u["MinAge"],
        "max_age": u["MaxAge"],
        "max_distance": u["MaxDistance"],
        "preferred_gender": u["PreferredGender"],
        "role": u["Role"],
        "verified_18_plus": bool(u["Verified18Plus"]),
        "interest_tag_ids": interest_ids,
    }

def get_current_user(creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme)) -> dict:
    if not creds:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    try:
        payload = jwt.decode(creds.credentials, JWT_SECRET, algorithms=[JWT_ALGO])
        uid = int(payload["sub"])
    except (jwt.InvalidTokenError, KeyError, ValueError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token.")

    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM Users WHERE UserID = %s", (uid,))
            user = cur.fetchone()
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account no longer exists.")
        return user
    finally:
        conn.close()

def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user["Role"] != "ADMIN":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required.")
    return user

# -------------------------------------------------------------------------
# Request Schemas
# -------------------------------------------------------------------------
class RegisterReq(BaseModel):
    email: str
    password: str = Field(min_length=6, max_length=128)
    first_name: str = Field(min_length=1, max_length=60)
    last_name: str = Field(default="", max_length=60)
    gender: Literal["M", "F", "OTHER"]
    preferred_gender: Literal["ALL", "M", "F", "OTHER"] = "ALL"
    birthday: date
    city: str
    intent: Literal["RELATIONSHIP", "MARRIAGE", "FRIENDS", "CASUAL"] = "RELATIONSHIP"
    confirm_18: bool

class VerifyReq(BaseModel):
    email: str
    code: str = Field(min_length=6, max_length=6)

class LoginReq(BaseModel):
    email: str
    password: str

class ProfileUpdateReq(BaseModel):
    bio: str = Field(default="", max_length=500)
    city: str
    intent: Literal["RELATIONSHIP", "MARRIAGE", "FRIENDS", "CASUAL"]
    min_age: int = Field(ge=18, le=99)
    max_age: int = Field(ge=18, le=99)
    max_distance: int = Field(ge=5, le=1000)
    preferred_gender: Literal["ALL", "M", "F", "OTHER"]
    interest_tag_ids: Optional[list[int]] = None

class SwipeReq(BaseModel):
    target_id: int
    action: Literal["LIKE", "PASS", "SUPER"]

class MessageReq(BaseModel):
    content: str = Field(min_length=1, max_length=1000)

class ReportReq(BaseModel):
    reported_id: int
    reason: str = Field(min_length=3, max_length=500)

class BlockReq(BaseModel):
    blocked_id: int

class ReportResolveReq(BaseModel):
    status: Literal["RESOLVED", "DISMISSED"]

# -------------------------------------------------------------------------
# Health & Optional Local Static Serving
# -------------------------------------------------------------------------
@app.get("/")
def serve_frontend():
    idx = pathlib.Path(__file__).parent / "index.html"
    if idx.exists():
        return FileResponse(idx)
    return {"service": "PF Dating API", "docs": "/docs"}

@app.get("/api/health")
def health():
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            cur.fetchone()
        return {"status": "ok"}
    finally:
        conn.close()

@app.get("/api/tags")
def list_tags():
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT TagID, TagName, TagNameZH, Category FROM InterestTags ORDER BY TagID")
            return cur.fetchall()
    finally:
        conn.close()

# -------------------------------------------------------------------------
# Auth Routes
# -------------------------------------------------------------------------
@app.post("/api/auth/register", status_code=201)
def register(body: RegisterReq):
    email = body.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")
    if not body.confirm_18 or calc_age(body.birthday) < 18:
        raise HTTPException(status_code=400, detail="You must confirm and be at least 18 years old.")
    if body.city not in CITY_COORDS:
        raise HTTPException(status_code=400, detail="Unsupported city selection.")
    lat, lon = CITY_COORDS[body.city]

    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO Users
                   (Email, PasswordHash, FirstName, LastName, Gender, Birthday, City,
                    Latitude, Longitude, Intent, EmailVerified, Verified18Plus,
                    PreferredGender, Role)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,FALSE,TRUE,%s,'USER')""",
                (
                    email, hash_pw(body.password), body.first_name.strip(),
                    body.last_name.strip(), body.gender, body.birthday,
                    body.city, lat, lon, body.intent, body.preferred_gender,
                ),
            )
        conn.commit()
    except pymysql.IntegrityError:
        conn.rollback()
        raise HTTPException(status_code=409, detail="Email is already registered.")
    except pymysql.MySQLError as e:
        conn.rollback()
        if e.args and e.args[0] == 1644:
            raise HTTPException(status_code=400, detail=e.args[1])
        raise HTTPException(status_code=500, detail="Database error during registration.")
    finally:
        conn.close()

    code = f"{secrets.randbelow(900000) + 100000}"
    PENDING_CODES[email] = {
        "code": code,
        "expires_at": datetime.now(timezone.utc) + timedelta(minutes=10),
    }
    print(f"[EMAIL VERIFICATION] {email} -> code: {code}")

    resp = {"message": "Verification code sent.", "email": email}
    if DEV_MODE:
        resp["dev_code"] = code
    return resp

@app.post("/api/auth/verify")
def verify_email(body: VerifyReq):
    email = body.email.strip().lower()
    entry = PENDING_CODES.get(email)
    if not entry or datetime.now(timezone.utc) > entry["expires_at"]:
        raise HTTPException(status_code=400, detail="Verification code expired. Request a new one.")
    if not secrets.compare_digest(body.code.strip(), entry["code"]):
        raise HTTPException(status_code=400, detail="Invalid verification code.")

    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("UPDATE Users SET EmailVerified = TRUE WHERE Email = %s", (email,))
            cur.execute("SELECT * FROM Users WHERE Email = %s", (email,))
            user = cur.fetchone()
            if not user:
                raise HTTPException(status_code=404, detail="Account not found.")
            cur.execute("SELECT TagID FROM UserInterest WHERE UserID = %s", (user["UserID"],))
            tag_ids = [r["TagID"] for r in cur.fetchall()]
        conn.commit()
    finally:
        conn.close()

    PENDING_CODES.pop(email, None)
    return {
        "access_token": make_token(user["UserID"], user["Role"]),
        "token_type": "bearer",
        "user": serialize_private_user(user, tag_ids),
    }

@app.post("/api/auth/login")
def login(body: LoginReq):
    email = body.email.strip().lower()
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM Users WHERE Email = %s", (email,))
            user = cur.fetchone()
            if not user or not verify_pw(body.password, user["PasswordHash"]):
                raise HTTPException(status_code=401, detail="Invalid email or password.")
            if not user["EmailVerified"]:
                raise HTTPException(status_code=403, detail="Please verify your email before logging in.")
            cur.execute("SELECT TagID FROM UserInterest WHERE UserID = %s", (user["UserID"],))
            tag_ids = [r["TagID"] for r in cur.fetchall()]
    finally:
        conn.close()

    return {
        "access_token": make_token(user["UserID"], user["Role"]),
        "token_type": "bearer",
        "user": serialize_private_user(user, tag_ids),
    }

# -------------------------------------------------------------------------
# Profile Routes (private fields shown ONLY to the account owner)
# -------------------------------------------------------------------------
@app.get("/api/me")
def get_me(user: dict = Depends(get_current_user)):
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT TagID FROM UserInterest WHERE UserID = %s", (user["UserID"],))
            tag_ids = [r["TagID"] for r in cur.fetchall()]
        return serialize_private_user(user, tag_ids)
    finally:
        conn.close()

@app.put("/api/me")
def update_me(body: ProfileUpdateReq, user: dict = Depends(get_current_user)):
    if body.max_age < body.min_age:
        raise HTTPException(status_code=400, detail="max_age must be >= min_age.")
    if body.city not in CITY_COORDS:
        raise HTTPException(status_code=400, detail="Unsupported city selection.")
    lat, lon = CITY_COORDS[body.city]
    uid = user["UserID"]

    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """UPDATE Users
                      SET Bio=%s, City=%s, Latitude=%s, Longitude=%s, Intent=%s,
                          MinAge=%s, MaxAge=%s, MaxDistance=%s, PreferredGender=%s
                    WHERE UserID=%s""",
                (
                    body.bio.strip(), body.city, lat, lon, body.intent,
                    body.min_age, body.max_age, body.max_distance,
                    body.preferred_gender, uid,
                ),
            )
            if body.interest_tag_ids is not None:
                cur.execute("SELECT TagID FROM InterestTags")
                valid_tags = {r["TagID"] for r in cur.fetchall()}
                clean_tags = [tid for tid in set(body.interest_tag_ids) if tid in valid_tags]
                cur.execute("DELETE FROM UserInterest WHERE UserID = %s", (uid,))
                if clean_tags:
                    cur.executemany(
                        "INSERT INTO UserInterest (UserID, TagID) VALUES (%s, %s)",
                        [(uid, tid) for tid in clean_tags],
                    )
            # Invalidate today's recommendation cache so new preferences take effect immediately
            cur.execute("DELETE FROM DailyRecommendation WHERE UserID = %s AND RecDate = CURDATE()", (uid,))
            cur.execute("SELECT * FROM Users WHERE UserID = %s", (uid,))
            updated = cur.fetchone()
            cur.execute("SELECT TagID FROM UserInterest WHERE UserID = %s", (uid,))
            tag_ids = [r["TagID"] for r in cur.fetchall()]
        conn.commit()
        return serialize_private_user(updated, tag_ids)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

# -------------------------------------------------------------------------
# Discover & Swipes (30/day cap, 3 Super Likes/day, FOR UPDATE locking)
# -------------------------------------------------------------------------
@app.get("/api/discover")
def get_discover(user: dict = Depends(get_current_user)):
    uid = user["UserID"]
    my_age = calc_age(user["Birthday"])

    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM DailyRecommendation WHERE UserID = %s AND RecDate = CURDATE()",
                (uid,),
            )
            if cur.fetchone()["cnt"] == 0:
                cur.execute("SELECT TagID FROM UserInterest WHERE UserID = %s", (uid,))
                my_tags = {r["TagID"] for r in cur.fetchall()}

                cur.execute(
                    """SELECT u.*
                         FROM Users u
                        WHERE u.UserID <> %s
                          AND u.Role = 'USER'
                          AND u.EmailVerified = TRUE
                          AND u.UserID NOT IN (SELECT TargetID FROM Swipes WHERE SwiperID = %s)
                          AND u.UserID NOT IN (SELECT BlockedID FROM Blocks WHERE BlockerID = %s)
                          AND u.UserID NOT IN (SELECT BlockerID FROM Blocks WHERE BlockedID = %s)
                          AND u.UserID NOT IN (
                              SELECT IF(UserAID = %s, UserBID, UserAID) FROM Matches WHERE UserAID = %s OR UserBID = %s
                          )""",
                    (uid, uid, uid, uid, uid, uid, uid),
                )
                pool = cur.fetchall()
                scored = []
                for cand in pool:
                    c_age = calc_age(cand["Birthday"])
                    if not (user["MinAge"] <= c_age <= user["MaxAge"]):
                        continue
                    if not (cand["MinAge"] <= my_age <= cand["MaxAge"]):
                        continue
                    if user["PreferredGender"] != "ALL" and user["PreferredGender"] != cand["Gender"]:
                        continue
                    if cand["PreferredGender"] != "ALL" and cand["PreferredGender"] != user["Gender"]:
                        continue
                    dist = haversine_km(
                        float(user["Latitude"]), float(user["Longitude"]),
                        float(cand["Latitude"]), float(cand["Longitude"]),
                    )
                    if dist > min(user["MaxDistance"], cand["MaxDistance"]):
                        continue

                    cur.execute("SELECT TagID FROM UserInterest WHERE UserID = %s", (cand["UserID"],))
                    c_tags = {r["TagID"] for r in cur.fetchall()}
                    shared = len(my_tags & c_tags)

                    score = 35 if cand["Intent"] == user["Intent"] else (
                        18 if cand["Intent"] in ("RELATIONSHIP", "MARRIAGE") and user["Intent"] in ("RELATIONSHIP", "MARRIAGE") else 6
                    )
                    score += min(35, shared * 10)
                    score += max(0, round(20 - dist * 0.25))
                    score += max(0, 10 - abs(my_age - c_age))
                    scored.append((uid, cand["UserID"], min(99, score), max(1, round(dist)), shared))

                scored.sort(key=lambda row: row[2], reverse=True)
                top30 = scored[:30]
                if top30:
                    cur.executemany(
                        """INSERT INTO DailyRecommendation
                           (UserID, TargetID, RecDate, Score, DistanceKm, SharedInterests)
                           VALUES (%s, %s, CURDATE(), %s, %s, %s)""",
                        top30,
                    )
                conn.commit()

            # Read remaining unswiped, unblocked, unmatched cards (strictly public fields only)
            cur.execute(
                """SELECT dr.TargetID, dr.Score, dr.DistanceKm, dr.SharedInterests,
                          u.FirstName, u.Birthday, u.City, u.Bio, u.Intent
                     FROM DailyRecommendation dr
                     JOIN Users u ON u.UserID = dr.TargetID
                    WHERE dr.UserID = %s
                      AND dr.RecDate = CURDATE()
                      AND u.UserID NOT IN (SELECT TargetID FROM Swipes WHERE SwiperID = %s)
                      AND u.UserID NOT IN (SELECT BlockedID FROM Blocks WHERE BlockerID = %s)
                      AND u.UserID NOT IN (SELECT BlockerID FROM Blocks WHERE BlockedID = %s)
                    ORDER BY dr.Score DESC""",
                (uid, uid, uid, uid),
            )
            rows = cur.fetchall()

            candidates = []
            for r in rows:
                cur.execute(
                    """SELECT it.TagName, it.TagNameZH
                         FROM UserInterest ui
                         JOIN InterestTags it ON it.TagID = ui.TagID
                        WHERE ui.UserID = %s""",
                    (r["TargetID"],),
                )
                tags = cur.fetchall()
                candidates.append({
                    "user_id": r["TargetID"],
                    "first_name": r["FirstName"],
                    "age": calc_age(r["Birthday"]),
                    "city": r["City"],
                    "distance_km": r["DistanceKm"],
                    "intent": r["Intent"],
                    "bio": r["Bio"],
                    "shared_interests": r["SharedInterests"],
                    "score": r["Score"],
                    "tags": tags,
                })

            cur.execute(
                """SELECT COUNT(*) AS cnt
                     FROM Swipes
                    WHERE SwiperID = %s AND Action = 'SUPER' AND DATE(SwipeTime) = CURDATE()""",
                (uid,),
            )
            supers_used = cur.fetchone()["cnt"]

        return {
            "remaining": len(candidates),
            "daily_cap": 30,
            "super_likes_left": max(0, 3 - supers_used),
            "candidates": candidates,
        }
    finally:
        conn.close()

@app.post("/api/swipes")
def create_swipe(body: SwipeReq, user: dict = Depends(get_current_user)):
    uid = user["UserID"]
    tid = body.target_id
    if uid == tid:
        raise HTTPException(status_code=400, detail="Cannot swipe on yourself.")

    lo, hi = (uid, tid) if uid < tid else (tid, uid)
    conn = get_conn()
    try:
        conn.begin()
        with conn.cursor() as cur:
            # Deterministic ordered row lock prevents deadlock & duplicate matches
            cur.execute(
                "SELECT UserID FROM Users WHERE UserID IN (%s, %s) ORDER BY UserID FOR UPDATE",
                (lo, hi),
            )
            if len(cur.fetchall()) < 2:
                raise HTTPException(status_code=404, detail="Target user not found.")

            if body.action == "SUPER":
                cur.execute(
                    """SELECT COUNT(*) AS cnt
                         FROM Swipes
                        WHERE SwiperID = %s AND Action = 'SUPER' AND DATE(SwipeTime) = CURDATE()""",
                    (uid,),
                )
                if cur.fetchone()["cnt"] >= 3:
                    raise HTTPException(status_code=429, detail="Daily Super Like limit reached (3/day).")

            cur.execute(
                "INSERT INTO Swipes (SwiperID, TargetID, Action) VALUES (%s, %s, %s)",
                (uid, tid, body.action),
            )

            matched_payload = None
            if body.action in ("LIKE", "SUPER"):
                cur.execute(
                    """SELECT 1 FROM Swipes
                        WHERE SwiperID = %s AND TargetID = %s AND Action IN ('LIKE', 'SUPER')""",
                    (tid, uid),
                )
                if cur.fetchone():
                    cur.execute(
                        """INSERT IGNORE INTO Matches (UserAID, UserBID, Status, CreatedAt, ExpireTime)
                           VALUES (%s, %s, 'PENDING', NOW(), DATE_ADD(NOW(), INTERVAL 72 HOUR))""",
                        (lo, hi),
                    )
                    cur.execute(
                        """SELECT m.MatchID, m.Status, m.ExpireTime, u.UserID, u.FirstName, u.Birthday
                             FROM Matches m
                             JOIN Users u ON u.UserID = %s
                            WHERE m.UserAID = %s AND m.UserBID = %s""",
                        (tid, lo, hi),
                    )
                    m = cur.fetchone()
                    if m:
                        matched_payload = {
                            "match_id": m["MatchID"],
                            "status": m["Status"],
                            "expire_time": iso_utc(m["ExpireTime"]),
                            "partner": {
                                "user_id": m["UserID"],
                                "first_name": m["FirstName"],
                                "age": calc_age(m["Birthday"]),
                            },
                        }
        conn.commit()
        return {"action": body.action, "matched": matched_payload is not None, "match": matched_payload}
    except pymysql.IntegrityError:
        conn.rollback()
        raise HTTPException(status_code=409, detail="You have already swiped this user.")
    except HTTPException:
        conn.rollback()
        raise
    finally:
        conn.close()

# -------------------------------------------------------------------------
# Matches & Chat (triggers validate + auto-promote PENDING -> ACTIVE)
# -------------------------------------------------------------------------
@app.get("/api/matches")
def list_matches(user: dict = Depends(get_current_user)):
    uid = user["UserID"]
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            expire_sweep(cur)
            cur.execute(
                """SELECT m.MatchID, m.Status, m.CreatedAt, m.ExpireTime,
                          u.UserID AS PartnerID, u.FirstName, u.Birthday
                     FROM Matches m
                     JOIN Users u ON u.UserID = IF(m.UserAID = %s, m.UserBID, m.UserAID)
                    WHERE m.UserAID = %s OR m.UserBID = %s
                    ORDER BY m.CreatedAt DESC""",
                (uid, uid, uid),
            )
            rows = cur.fetchall()
        conn.commit()
        return [
            {
                "match_id": r["MatchID"],
                "status": r["Status"],
                "created_at": iso_utc(r["CreatedAt"]),
                "expire_time": iso_utc(r["ExpireTime"]),
                "partner": {
                    "user_id": r["PartnerID"],
                    "first_name": r["FirstName"],
                    "age": calc_age(r["Birthday"]),
                },
            }
            for r in rows
        ]
    finally:
        conn.close()

@app.get("/api/matches/{match_id}/messages")
def get_messages(match_id: int, user: dict = Depends(get_current_user)):
    uid = user["UserID"]
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            expire_sweep(cur)
            cur.execute("SELECT UserAID, UserBID, Status FROM Matches WHERE MatchID = %s", (match_id,))
            m = cur.fetchone()
            if not m:
                raise HTTPException(status_code=404, detail="Match not found.")
            if uid not in (m["UserAID"], m["UserBID"]):
                raise HTTPException(status_code=403, detail="Not authorized for this conversation.")
            cur.execute(
                """SELECT MessageID, SenderID, Content, SentTime
                     FROM Messages
                    WHERE MatchID = %s
                    ORDER BY SentTime ASC, MessageID ASC""",
                (match_id,),
            )
            msgs = cur.fetchall()
        conn.commit()
        return {
            "match_id": match_id,
            "status": m["Status"],
            "messages": [
                {
                    "message_id": x["MessageID"],
                    "sender_id": x["SenderID"],
                    "content": x["Content"],
                    "sent_time": iso_utc(x["SentTime"]),
                }
                for x in msgs
            ],
        }
    finally:
        conn.close()

@app.post("/api/matches/{match_id}/messages", status_code=201)
def send_message(match_id: int, body: MessageReq, user: dict = Depends(get_current_user)):
    text = body.content.strip()
    if not text:
        raise HTTPException(status_code=400, detail="Message cannot be empty.")

    uid = user["UserID"]
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            expire_sweep(cur)
            cur.execute(
                "INSERT INTO Messages (MatchID, SenderID, Content) VALUES (%s, %s, %s)",
                (match_id, uid, text),
            )
            msg_id = cur.lastrowid
            cur.execute("SELECT Status FROM Matches WHERE MatchID = %s", (match_id,))
            status_after = cur.fetchone()["Status"]
            cur.execute("SELECT SentTime FROM Messages WHERE MessageID = %s", (msg_id,))
            sent_time = cur.fetchone()["SentTime"]
        conn.commit()
        return {
            "message_id": msg_id,
            "sender_id": uid,
            "content": text,
            "sent_time": iso_utc(sent_time),
            "match_status": status_after,
        }
    except pymysql.MySQLError as e:
        conn.rollback()
        if e.args and e.args[0] == 1644:  # Trigger SIGNAL SQLSTATE '45000'
            raise HTTPException(status_code=409, detail=e.args[1])
        raise HTTPException(status_code=500, detail="Failed to send message.")
    finally:
        conn.close()

@app.post("/api/matches/{match_id}/unmatch")
def unmatch(match_id: int, user: dict = Depends(get_current_user)):
    uid = user["UserID"]
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT UserAID, UserBID FROM Matches WHERE MatchID = %s", (match_id,))
            m = cur.fetchone()
            if not m:
                raise HTTPException(status_code=404, detail="Match not found.")
            if uid not in (m["UserAID"], m["UserBID"]):
                raise HTTPException(status_code=403, detail="Not authorized.")
            cur.execute("UPDATE Matches SET Status = 'CANCELLED' WHERE MatchID = %s", (match_id,))
        conn.commit()
        return {"match_id": match_id, "status": "CANCELLED"}
    finally:
        conn.close()

# -------------------------------------------------------------------------
# Safety: Reports & Blocks
# -------------------------------------------------------------------------
@app.post("/api/reports", status_code=201)
def create_report(body: ReportReq, user: dict = Depends(get_current_user)):
    if user["UserID"] == body.reported_id:
        raise HTTPException(status_code=400, detail="Cannot report yourself.")
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO Reports (ReporterID, ReportedID, Reason) VALUES (%s, %s, %s)",
                (user["UserID"], body.reported_id, body.reason.strip()),
            )
            rid = cur.lastrowid
        conn.commit()
        return {"report_id": rid, "status": "OPEN"}
    finally:
        conn.close()

@app.post("/api/blocks", status_code=201)
def block_user(body: BlockReq, user: dict = Depends(get_current_user)):
    uid = user["UserID"]
    if uid == body.blocked_id:
        raise HTTPException(status_code=400, detail="Cannot block yourself.")
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            # AFTER INSERT trigger cancels any PENDING/ACTIVE match automatically
            cur.execute(
                "INSERT IGNORE INTO Blocks (BlockerID, BlockedID) VALUES (%s, %s)",
                (uid, body.blocked_id),
            )
        conn.commit()
        return {"blocked_id": body.blocked_id, "status": "blocked"}
    finally:
        conn.close()

# -------------------------------------------------------------------------
# Admin-Only Moderation Endpoints (strict server-side RBAC)
# -------------------------------------------------------------------------
@app.get("/api/admin/reports")
def admin_list_reports(admin: dict = Depends(require_admin)):
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT r.ReportID, r.Reason, r.Status, r.CreatedAt,
                          rep.FirstName AS ReporterName,
                          tgt.FirstName AS ReportedName
                     FROM Reports r
                     JOIN Users rep ON rep.UserID = r.ReporterID
                     JOIN Users tgt ON tgt.UserID = r.ReportedID
                    ORDER BY r.CreatedAt DESC"""
            )
            rows = cur.fetchall()
        return [
            {
                "report_id": r["ReportID"],
                "reporter_name": r["ReporterName"],
                "reported_name": r["ReportedName"],
                "reason": r["Reason"],
                "status": r["Status"],
                "created_at": iso_utc(r["CreatedAt"]),
            }
            for r in rows
        ]
    finally:
        conn.close()

@app.patch("/api/admin/reports/{report_id}")
def admin_resolve_report(report_id: int, body: ReportResolveReq, admin: dict = Depends(require_admin)):
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("UPDATE Reports SET Status = %s WHERE ReportID = %s", (body.status, report_id))
            if cur.rowcount == 0:
                raise HTTPException(status_code=404, detail="Report not found.")
        conn.commit()
        return {"report_id": report_id, "status": body.status}
    finally:
        conn.close()