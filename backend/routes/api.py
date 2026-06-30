import json
from flask import Blueprint, jsonify, g, request
import audit
from database import get_db
from decorators import require_auth, require_role
from config import Config

api_bp = Blueprint("api", __name__)


# Health check

@api_bp.get("/health")
def health():
    return jsonify({"status": "ok", "service": "SecureAuth"})

# User profile (any authenticated user) 

@api_bp.get("/profile")
@require_auth
def profile():
    db   = get_db()
    user = db.execute(
        "SELECT id, username, email, role, mfa_enabled, created_at"
        " FROM users WHERE id=?",
        (g.current_user["sub"],)
    ).fetchone()
    return jsonify(dict(user))

# Manager: view security reports (manager + admin only)

@api_bp.get("/reports")
@require_role("manager", "admin")
def reports():
    return jsonify({
        "reports": [
            {"id": 1, "title": "Q1 Security Summary",  "date": "2025-03-31", "status": "Final"},
            {"id": 2, "title": "Threat Intelligence Report", "date": "2025-04-15", "status": "Review"},
            {"id": 3, "title": "Compliance Audit Log", "date": "2025-05-01", "status": "Draft"},
        ]
    })

# Admin: view all users (admin only)

@api_bp.get("/admin/users")
@require_role("admin")
def admin_users():
    db    = get_db()
    users = db.execute(
        "SELECT id, username, email, role, mfa_enabled, created_at, is_active"
        " FROM users"
    ).fetchall()
    return jsonify({"users": [dict(u) for u in users]})

# Admin: toggle user active state (admin only)

@api_bp.post("/admin/users/<user_id>/toggle")
@require_role("admin")
def toggle_user(user_id):
    db   = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE id=?", (user_id,)
    ).fetchone()

    if not user:
        return jsonify({"error": "User not found"}), 404

    new_state = 0 if user["is_active"] else 1
    db.execute("UPDATE users SET is_active=? WHERE id=?", (new_state, user_id))
    db.commit()

    audit.log(
        "user_toggled",
        user=g.current_user["username"],
        ip=request.remote_addr,
        target=user["username"],
        active=bool(new_state),
    )
    return jsonify({"is_active": bool(new_state)})

# Admin: view system logs (admin only)

@api_bp.get("/admin/logs")
@require_role("admin")
def admin_logs():
    try:
        with open(Config.LOG_PATH) as f:
            lines = f.readlines()[-50:]
        logs = [json.loads(line) for line in lines if line.strip()]
    except Exception:
        logs = []

    return jsonify({"logs": list(reversed(logs))})

# Admin: delete user (admin only, cannot delete self)

@api_bp.delete("/admin/users/<user_id>")
@require_role("admin")
def delete_user(user_id):
    db   = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()

    if not user:
        return jsonify({"error": "User not found"}), 404

    # Prevent admin from deleting themselves
    if user_id == g.current_user["sub"]:
        return jsonify({"error": "You cannot delete your own account"}), 400

    db.execute("DELETE FROM users WHERE id=?", (user_id,))
    db.execute("DELETE FROM refresh_tokens WHERE user_id=?", (user_id,))
    db.commit()

    audit.log(
        "user_deleted",
        user=g.current_user["username"],
        ip=request.remote_addr,
        target=user["username"],
    )
    return jsonify({"deleted": True, "username": user["username"]})
