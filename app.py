"""
app.py - Main Flask Application for Map-Based Password Authentication

Explanation for Students & Faculty:
-----------------------------------
This file serves as the web controller. It defines:
1. Routes for user registration, location-based login, and authenticated dashboard.
2. Session-based authentication guards (ensuring unauthorized users cannot view dashboard).
3. JSON API endpoints for AJAX-based interactive map authentication and geofence boundary verification.
"""

import os
from functools import wraps
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    jsonify
)

import database
from haversine import (
    haversine_distance,
    validate_coordinates,
    validate_radius
)

app = Flask(__name__)
# Secret key used for signing session cookies securely
app.secret_key = os.environ.get("SECRET_KEY", "student_college_project_secret_key_2026")


def get_current_db():
    """Returns database path configured in Flask config, or default database."""
    return app.config.get("DB_PATH", database.DEFAULT_DB_PATH)


def login_required(f):
    """Decorator to protect routes from unauthorized access."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user" not in session:
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({
                    "success": False,
                    "authenticated": False,
                    "error": "Session expired or unauthorized. Please log in again.",
                    "redirect": url_for("login_page")
                }), 401
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("login_page"))
        return f(*args, **kwargs)
    return decorated_function


# Ensure database tables exist upon server start
with app.app_context():
    database.init_db(get_current_db())


@app.route("/")
def index():
    """Home landing page explaining the system architecture and features."""
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register_page():
    """Handles user registration with username, password, and secret location pin."""
    if request.method == "POST":
        # Check if request came as JSON (AJAX) or HTML Form
        if request.is_json:
            data = request.get_json()
            username = data.get("username")
            password = data.get("password")
            lat = data.get("lat")
            lon = data.get("lon")
            radius = data.get("radius", 100.0)
            is_ajax = True
        else:
            username = request.form.get("username")
            password = request.form.get("password")
            lat = request.form.get("lat")
            lon = request.form.get("lon")
            radius = request.form.get("radius", 100.0)
            is_ajax = False

        success, message = database.register_user(
            username=username,
            password=password,
            secret_lat=lat,
            secret_lon=lon,
            radius_meters=radius,
            db_path=get_current_db()
        )

        if is_ajax:
            return jsonify({"success": success, "message": message})

        if success:
            flash(message + " You can now log in using your location password.", "success")
            return redirect(url_for("login_page"))
        else:
            flash(message, "danger")
            return render_template("register.html", username=username, radius=radius)

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login_page():
    """Handles location-based login with tolerant distance verification."""
    if request.method == "POST":
        if request.is_json:
            data = request.get_json()
            username = data.get("username")
            password = data.get("password")
            lat = data.get("lat")
            lon = data.get("lon")
            is_ajax = True
        else:
            username = request.form.get("username")
            password = request.form.get("password")
            lat = request.form.get("lat")
            lon = request.form.get("lon")
            is_ajax = False

        authenticated, message, safe_user = database.verify_user_login(
            username=username,
            password=password,
            claimed_lat=lat,
            claimed_lon=lon,
            db_path=get_current_db()
        )

        if authenticated and safe_user:
            # Store safe user profile in session (NEVER store secret coords or password hashes)
            session["user"] = {
                "id": safe_user["id"],
                "username": safe_user["username"],
                "radius_meters": safe_user["radius_meters"],
                "last_distance": safe_user.get("computed_distance", 0.0)
            }

            if is_ajax:
                return jsonify({"success": True, "message": message, "redirect": url_for("dashboard")})

            flash(message, "success")
            return redirect(url_for("dashboard"))
        else:
            if is_ajax:
                return jsonify({"success": False, "message": message})

            flash(message, "danger")
            return render_template("login.html", username=username)

    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    """Secure user dashboard showing session details and recent audit logs."""
    logs = database.get_auth_logs(limit=15, db_path=get_current_db())
    # Filter logs for current user for privacy in user view
    user_logs = [l for l in logs if l["username"].lower() == session["user"]["username"].lower()]
    return render_template("dashboard.html", user=session["user"], logs=user_logs)


@app.route("/logout")
def logout():
    """Logs the user out by clearing the session."""
    session.clear()
    flash("You have been logged out successfully.", "info")
    return redirect(url_for("login_page"))


@app.route("/api/geofence-check", methods=["POST"])
@login_required
def api_geofence_check():
    """
    Authoritative server-side geofence boundary verification.
    Computes Haversine distance between current device coordinates and stored secret coordinates.
    If the device is outside the user's radius_meters:
      - Clears the authenticated session immediately.
      - Records GEOFENCE_LOGOUT audit log.
      - Sets exact flash message: "You are outside the prescribed login zone. You have been logged out."
      - Returns JSON indicating inside=False and redirect to login_page.
    NEVER leaks secret coordinates to the client.
    """
    data = request.get_json() or {}
    lat = data.get("lat")
    lon = data.get("lon")

    valid_coords, err_coords = validate_coordinates(lat, lon)
    if not valid_coords:
        return jsonify({"success": False, "error": f"Invalid coordinates: {err_coords}"}), 400

    username = session["user"]["username"]
    user = database.get_user_by_username(username, db_path=get_current_db())
    if not user:
        session.clear()
        return jsonify({
            "success": False,
            "authenticated": False,
            "error": "User account not found.",
            "redirect": url_for("login_page")
        }), 401

    secret_lat = user["secret_lat"]
    secret_lon = user["secret_lon"]
    tolerance = float(user["radius_meters"])

    distance = haversine_distance(secret_lat, secret_lon, lat, lon)
    is_inside = distance <= tolerance

    if not is_inside:
        # Device moved outside permitted zone
        database.log_auth_attempt(
            username=username,
            claimed_lat=float(lat),
            claimed_lon=float(lon),
            computed_distance=distance,
            tolerance=tolerance,
            status="GEOFENCE_LOGOUT",
            details=f"Automatic Geofence Logout: Device outside zone ({distance:.1f}m > {tolerance:.1f}m)",
            db_path=get_current_db()
        )
        # Clear the authenticated session through a safe logout flow
        session.clear()
        # Set exact flash message for login redirect
        flash("You are outside the prescribed login zone. You have been logged out.", "danger")

        return jsonify({
            "success": True,
            "inside": False,
            "distance": round(distance, 1),
            "tolerance": tolerance,
            "message": "You are outside the prescribed login zone. You have been logged out.",
            "redirect": url_for("login_page")
        })

    # Device is safely inside permitted zone
    return jsonify({
        "success": True,
        "inside": True,
        "distance": round(distance, 1),
        "tolerance": tolerance,
        "message": "Device is within the permitted geofence zone."
    })


if __name__ == "__main__":
    # Standard development server port
    print("Starting Map-Based Password Authentication Server on http://127.0.0.1:5000 ...")
    app.run(host="127.0.0.1", port=5000, debug=True)
