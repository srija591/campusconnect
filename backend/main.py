from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from typing import Optional
from datetime import datetime, timedelta
from passlib.context import CryptContext
from jose import JWTError, jwt
import uuid, json, os

SECRET_KEY = "campusconnect-secret-2026"
ALGORITHM  = "HS256"
TOKEN_EXPIRE_MINUTES = 60 * 24

pwd_ctx = CryptContext(schemes=["sha256_crypt"], deprecated="auto")
oauth2  = OAuth2PasswordBearer(tokenUrl="/auth/login")

DB_FILE = "db.json"

def load_db():
    if os.path.exists(DB_FILE):
        with open(DB_FILE) as f:
            return json.load(f)
    return {"users": {}, "tasks": {}, "submissions": {}}

def save_db(db):
    with open(DB_FILE, "w") as f:
        json.dump(db, f, indent=2)

db = load_db()

if "admin@campusconnect.com" not in db["users"]:
    db["users"]["admin@campusconnect.com"] = {
        "id": "org-001", "name": "UnsaidTalks Admin",
        "email": "admin@campusconnect.com",
        "hashed_password": pwd_ctx.hash("admin123"),
        "role": "org", "college": "HQ",
        "points": 0, "badges": [], "streak": 0,
        "last_active": str(datetime.utcnow().date()),
        "created_at": str(datetime.utcnow())
    }
    save_db(db)

if not db["tasks"]:
    for t in [
        {"id":"t1","title":"Share on LinkedIn","description":"Post about CampusConnect on LinkedIn with hashtag CampusConnect","points":50,"deadline":"2026-05-10","proof_type":"link","status":"active","created_by":"org-001"},
        {"id":"t2","title":"Refer 3 Friends","description":"Get 3 friends to register using your referral code","points":150,"deadline":"2026-05-15","proof_type":"screenshot","status":"active","created_by":"org-001"},
        {"id":"t3","title":"Write a Blog Post","description":"Write a 500-word blog about your campus ambassador experience","points":100,"deadline":"2026-05-20","proof_type":"link","status":"active","created_by":"org-001"},
        {"id":"t4","title":"Host an Info Session","description":"Host a 30-min info session about UnsaidTalks at your college","points":200,"deadline":"2026-05-25","proof_type":"screenshot","status":"active","created_by":"org-001"},
        {"id":"t5","title":"Instagram Story","description":"Post an Instagram story tagging unsaidtalks","points":30,"deadline":"2026-05-05","proof_type":"screenshot","status":"active","created_by":"org-001"},
    ]:
        db["tasks"][t["id"]] = t
    save_db(db)


class RegisterRequest(BaseModel):
    name: str
    email: str
    password: str
    role: str = "ambassador"
    college: Optional[str] = ""

class TaskCreate(BaseModel):
    title: str
    description: str
    points: int
    deadline: str
    proof_type: str

class SubmissionCreate(BaseModel):
    task_id: str
    proof: str

class SubmissionReview(BaseModel):
    submission_id: str
    action: str
    note: Optional[str] = ""


def create_token(email: str):
    exp = datetime.utcnow() + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    return jwt.encode({"sub": email, "exp": exp}, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(token: str = Depends(oauth2)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email = payload.get("sub")
        if not email or email not in db["users"]:
            raise HTTPException(status_code=401, detail="Invalid token")
        return db["users"][email]
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

def require_org(user=Depends(get_current_user)):
    if user["role"] != "org":
        raise HTTPException(status_code=403, detail="Org admin only")
    return user

def safe_user(u):
    return {k: v for k, v in u.items() if k != "hashed_password"}

def award_badges(email: str):
    u = db["users"][email]
    pts = u["points"]
    badges = u.get("badges", [])
    approved_count = len([s for s in db["submissions"].values()
                          if s["ambassador_email"] == email and s["status"] == "approved"])
    checks = [
        ("First Step",     pts >= 10),
        ("Hustler",        pts >= 200),
        ("Ambassador Pro", pts >= 500),
        ("Elite CA",       pts >= 1000),
        ("Task Crusher",   approved_count >= 1),
        ("5-Task Hero",    approved_count >= 5),
    ]
    for name, condition in checks:
        if condition and name not in badges:
            badges.append(name)
    u["badges"] = badges
    save_db(db)


app = FastAPI(title="CampusConnect API", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    return {"message": "CampusConnect API v2.0 running OK"}


@app.post("/auth/register")
def register(req: RegisterRequest):
    if req.email in db["users"]:
        raise HTTPException(400, "Email already registered")
    user = {
        "id": str(uuid.uuid4())[:8],
        "name": req.name, "email": req.email,
        "hashed_password": pwd_ctx.hash(req.password),
        "role": req.role, "college": req.college or "",
        "points": 0, "badges": [], "streak": 0,
        "last_active": str(datetime.utcnow().date()),
        "created_at": str(datetime.utcnow())
    }
    db["users"][req.email] = user
    save_db(db)
    return {"access_token": create_token(req.email), "token_type": "bearer", "user": safe_user(user)}


@app.post("/auth/login")
def login(form: OAuth2PasswordRequestForm = Depends()):
    user = db["users"].get(form.username)
    if not user or not pwd_ctx.verify(form.password, user["hashed_password"]):
        raise HTTPException(401, "Invalid email or password")
    today = str(datetime.utcnow().date())
    yesterday = str((datetime.utcnow() - timedelta(days=1)).date())
    if user.get("last_active") == yesterday:
        user["streak"] = user.get("streak", 0) + 1
    elif user.get("last_active") != today:
        user["streak"] = 1
    user["last_active"] = today
    save_db(db)
    return {"access_token": create_token(form.username), "token_type": "bearer", "user": safe_user(user)}


@app.get("/auth/me")
def me(user=Depends(get_current_user)):
    return safe_user(user)


@app.get("/tasks")
def get_tasks(user=Depends(get_current_user)):
    tasks = [dict(t) for t in db["tasks"].values()]
    if user["role"] == "ambassador":
        my_subs = {s["task_id"]: s["status"]
                   for s in db["submissions"].values()
                   if s["ambassador_email"] == user["email"]}
        for t in tasks:
            t["my_status"] = my_subs.get(t["id"], "not_started")
    return tasks


@app.post("/tasks")
def create_task(task: TaskCreate, user=Depends(require_org)):
    tid = "t" + str(uuid.uuid4())[:6]
    obj = {**task.dict(), "id": tid, "status": "active", "created_by": user["id"]}
    db["tasks"][tid] = obj
    save_db(db)
    return obj


@app.delete("/tasks/{task_id}")
def delete_task(task_id: str, user=Depends(require_org)):
    if task_id not in db["tasks"]:
        raise HTTPException(404, "Task not found")
    del db["tasks"][task_id]
    save_db(db)
    return {"message": "Task deleted"}


@app.post("/submissions")
def submit_task(sub: SubmissionCreate, user=Depends(get_current_user)):
    if user["role"] == "org":
        raise HTTPException(403, "Only ambassadors can submit tasks")
    for s in db["submissions"].values():
        if s["task_id"] == sub.task_id and s["ambassador_email"] == user["email"]:
            raise HTTPException(400, "You already submitted this task")
    task = db["tasks"].get(sub.task_id)
    if not task:
        raise HTTPException(404, "Task not found")
    sid = "sub" + str(uuid.uuid4())[:6]
    obj = {
        "id": sid, "task_id": sub.task_id,
        "task_title": task["title"], "task_points": task["points"],
        "ambassador_email": user["email"], "ambassador_name": user["name"],
        "college": user.get("college", ""), "proof": sub.proof,
        "status": "pending", "review_note": "",
        "submitted_at": str(datetime.utcnow()), "reviewed_at": ""
    }
    db["submissions"][sid] = obj
    save_db(db)
    return obj


@app.get("/submissions")
def get_submissions(user=Depends(get_current_user)):
    all_subs = list(db["submissions"].values())
    if user["role"] == "org":
        return all_subs
    return [s for s in all_subs if s["ambassador_email"] == user["email"]]


@app.post("/submissions/review")
def review_submission(rev: SubmissionReview, user=Depends(require_org)):
    sub = db["submissions"].get(rev.submission_id)
    if not sub:
        raise HTTPException(404, "Submission not found")
    if sub["status"] != "pending":
        raise HTTPException(400, f"Already {sub['status']} - cannot review again")
    sub["status"] = "approved" if rev.action == "approve" else "rejected"
    sub["review_note"] = rev.note or ""
    sub["reviewed_at"] = str(datetime.utcnow())
    if rev.action == "approve":
        pts = sub.get("task_points", 0)
        db["users"][sub["ambassador_email"]]["points"] += pts
        award_badges(sub["ambassador_email"])
    save_db(db)
    return sub


@app.get("/leaderboard")
def leaderboard(user=Depends(get_current_user)):
    result = []
    for u in db["users"].values():
        if u["role"] == "ambassador":
            result.append({
                "name": u["name"],
                "college": u.get("college", ""),
                "points": u["points"],
                "badges": u.get("badges", []),
                "streak": u.get("streak", 0)
            })
    return sorted(result, key=lambda x: x["points"], reverse=True)


@app.get("/analytics")
def analytics(user=Depends(require_org)):
    all_subs    = list(db["submissions"].values())
    ambassadors = [u for u in db["users"].values() if u["role"] == "ambassador"]
    approved    = [s for s in all_subs if s["status"] == "approved"]
    pending     = [s for s in all_subs if s["status"] == "pending"]
    rejected    = [s for s in all_subs if s["status"] == "rejected"]
    total_pts   = sum(s.get("task_points", 0) for s in approved)
    college_pts = {}
    for a in ambassadors:
        c = a.get("college") or "Unknown"
        college_pts[c] = college_pts.get(c, 0) + a["points"]
    top_colleges = sorted(
        [{"college": k, "points": v} for k, v in college_pts.items()],
        key=lambda x: x["points"], reverse=True
    )[:5]
    return {
        "total_ambassadors": len(ambassadors),
        "total_tasks": len(db["tasks"]),
        "total_submissions": len(all_subs),
        "approved": len(approved),
        "pending": len(pending),
        "rejected": len(rejected),
        "total_points_awarded": total_pts,
        "top_colleges": top_colleges
    }
