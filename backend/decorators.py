from functools import wraps
from flask import request, jsonify, g
import jwt
import audit
from tokens import decode_access_token

def require_auth(f):
    """
    Decorator to enforce JWT-based authentication on API routes.
    Checks for a Bearer token in the Authorization header, decodes it, 
    and stores user info in Flask's `g` for downstream use. Handles token expiration and invalid tokens gracefully.
    """
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header"}), 401

        token = auth_header.split(" ", 1)[1]
        try:
            g.current_user = decode_access_token(token)
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired — please log in again"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401

        return f(*args, **kwargs)
    return wrapper

def require_role(*roles):
    """
    Decorator to enforce that the authenticated user has one of the specified roles.
    Should be used in conjunction with @require_auth to ensure the user is authenticated first.
    Logs access denials for auditing purposes. Accepts multiple roles, allowing access if the user has any one of them.
    """
    def decorator(f):
        @wraps(f)
        @require_auth
        def wrapper(*args, **kwargs):
            user_role = g.current_user.get("role")
            if user_role not in roles:
                audit.log(
                    "access_denied",
                    user=g.current_user.get("username"),
                    ip=request.remote_addr,
                    required=list(roles),
                    path=request.path,
                )
                return jsonify({
                    "error": f"Forbidden — requires role: {' or '.join(roles)}"
                }), 403
            return f(*args, **kwargs)
        return wrapper
    return decorator
