from flask import Flask
from config import Config
from database import init_db
from routes.auth import auth_bp
from routes.api import api_bp
from routes.frontend import frontend_bp
import webbrowser, threading

app = Flask(__name__, template_folder="../frontend/templates",
            static_folder="../frontend/static")
app.config.from_object(Config)

# Register blueprints
app.register_blueprint(auth_bp,     url_prefix="/api/auth")
app.register_blueprint(api_bp,      url_prefix="/api")
app.register_blueprint(frontend_bp)

@app.after_request
def add_cors(response):
    response.headers["Access-Control-Allow-Origin"]  = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
    return response

@app.before_request
def handle_options():
    from flask import request, jsonify
    if request.method == "OPTIONS":
        return jsonify({}), 200

if __name__ == "__main__":
    init_db()
    print("\n" + "=" * 45)
    print("  SecureAuth System By Suyash Khare 22ADV3CSF0096")
    print("=" * 45)
    print("  URL      : http://localhost:5000")
    print("  Username : admin")
    print("  Password : Admin@12345")
    print("=" * 45 + "\n")
    threading.Timer(1.0, lambda: webbrowser.open("http://localhost:5000")).start()
    app.run(debug=False, port=5000)
