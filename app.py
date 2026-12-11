
from datetime import datetime

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)

from werkzeug.security import (
    check_password_hash,
    generate_password_hash
)

from database import (
    fetch_one,
    fetch_all,
    get_table_count,
    get_connection
)

from config import Config


# =========================================================
# 1. APPLICATION CONFIGURATION
# =========================================================

app = Flask(__name__)
app.config.from_object(Config)


# =========================================================
# 2. AUTHENTICATION AND AUTHORIZATION
# =========================================================

def login_required():
    return "user_id" in session


def admin_required():
    return login_required() and session.get("role") == "Admin"


def login_check():
    if not login_required():
        return redirect(url_for("login"))
    return None


def admin_check():
    if not admin_required():
        flash("Admin access required.", "error")
        return redirect(url_for("dashboard"))
    return None


# =========================================================
# 3. AUDIT LOG HELPER
# =========================================================

def write_audit(cursor, action, entity_type, entity_id=None, details=None):
    actor = session.get("username", "System")

    cursor.execute(
        """
        INSERT INTO audit_logs
        (actor, action, entity_type, entity_id, details)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (actor, action, entity_type, entity_id, details)
    )


# =========================================================
# 4. HOME
# =========================================================

@app.route("/")
def home():
    if login_required():
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# =========================================================
# 5. LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if login_required():
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = fetch_one(
            """
            SELECT
                user_id,
                full_name,
                username,
                password_hash,
                role,
                status
            FROM users
            WHERE username = %s
            """,
            (username,)
        )

        if (
            user
            and user["status"] == "Active"
            and user["password_hash"]
            and check_password_hash(
                user["password_hash"],
                password
            )
        ):

            session.clear()

            session["user_id"] = user["user_id"]
            session["full_name"] = user["full_name"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            flash("Login successful.", "success")

            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


# =========================================================
# 6. DASHBOARD
# =========================================================


@app.route("/dashboard")
def dashboard():

    if not login_required():
        return redirect(url_for("login"))

    statistics = {
        "total_users": get_table_count("users"),
        "total_databases": get_table_count("governed_databases"),
        "total_requests": get_table_count("access_requests"),
        "total_grants": get_table_count("access_grants"),
        "total_risks": get_table_count("security_risks")
    }

    recent_requests = fetch_all(
        """
        SELECT
            ar.request_id,
            ar.permission_level,
            ar.access_type,
            ar.status,
            ar.requested_at,
            u.full_name,
            gd.name AS database_name
        FROM access_requests ar
        LEFT JOIN users u
            ON ar.user_id = u.user_id
        LEFT JOIN governed_databases gd
            ON ar.database_id = gd.database_id
        ORDER BY ar.requested_at DESC
        LIMIT 5
        """
    )

    return render_template(
        "dashboard.html",
        statistics=statistics,
        recent_requests=recent_requests
    )


# =========================================================
# 7. USER MANAGEMENT
# =========================================================

@app.route("/users")
def users():

    if not admin_required():
        return redirect(url_for("dashboard"))

    all_users = fetch_all(
        """
        SELECT
            u.user_id,
            u.full_name,
            u.username,
            u.email,
            u.department_id,
            u.job_title,
            u.status,
            u.role,
            u.created_at,
            d.name AS department_name
        FROM users u
        LEFT JOIN departments d
            ON u.department_id = d.department_id
        ORDER BY u.user_id DESC
        """
    )

    return render_template(
        "users.html",
        users=all_users
    )


# =========================================================
# 8. DATABASE MANAGEMENT
# =========================================================

@app.route("/databases")
def databases():

    if not admin_required():
        return redirect(url_for("dashboard"))

    all_databases = fetch_all(
        """
        SELECT
            database_id,
            name,
            environment,
            owner_team,
            description,
            sensitivity,
            status,
            created_at
        FROM governed_databases
        ORDER BY database_id DESC
        """
    )

    return render_template(
        "databases.html",
        databases=all_databases
    )


# =========================================================
# 9. SEND ACCESS REQUEST
# =========================================================

@app.route("/send-request", methods=["GET", "POST"])
def send_request():

    if not login_required():
        return redirect(url_for("login"))

    available_databases = fetch_all(
        """
        SELECT
            database_id,
            name,
            environment,
            sensitivity
        FROM governed_databases
        WHERE status = 'Active'
        ORDER BY name
        """
    )

    if request.method == "POST":

        database_id = request.form.get("database_id")

        permission = request.form.get(
            "permission_level",
            request.form.get("permission", "")
        )

        access_type = request.form.get(
            "access_type",
            "Temporary"
        )

        justification = request.form.get(
            "justification",
            request.form.get("reason", "")
        ).strip()

        requested_until = request.form.get(
            "requested_until",
            ""
        ).strip()

        if permission not in ("Read", "Write", "Admin"):
            flash("Please select a valid permission.", "error")
            return redirect(url_for("send_request"))

        if access_type not in ("Temporary", "Permanent"):
            flash("Please select a valid access type.", "error")
            return redirect(url_for("send_request"))

        if not database_id or not justification:
            flash("Please complete all required fields.", "error")
            return redirect(url_for("send_request"))

        if access_type == "Temporary":

            if not requested_until:
                flash("Please provide an expiry date for temporary access.", "error")
                return redirect(url_for("send_request"))

            try:
                requested_until = datetime.strptime(
                    requested_until,
                    "%Y-%m-%dT%H:%M"
                )

                if requested_until <= datetime.now():
                    flash("Expiry date must be in the future.", "error")
                    return redirect(url_for("send_request"))

            except ValueError:
                flash("Invalid expiry date.", "error")
                return redirect(url_for("send_request"))

        else:
            requested_until = None

        database = fetch_one(
            """
            SELECT database_id
            FROM governed_databases
            WHERE database_id = %s
              AND status = 'Active'
            """,
            (database_id,)
        )

        if not database:
            flash("Selected database is unavailable.", "error")
            return redirect(url_for("send_request"))

        connection = get_connection()

        if connection is None:
            flash("Database connection failed.", "error")
            return redirect(url_for("send_request"))

        cursor = connection.cursor()

        try:

            cursor.execute(
                """
                INSERT INTO access_requests
                (
                    user_id,
                    database_id,
                    permission_level,
                    access_type,
                    requested_until,
                    justification,
                    status
                )
                VALUES (%s, %s, %s, %s, %s, %s, 'Pending')
                """,
                (
                    session["user_id"],
                    database_id,
                    permission,
                    access_type,
                    requested_until,
                    justification
                )
            )

            request_id = cursor.lastrowid

            write_audit(
                cursor,
                "Access request submitted",
                "Access Request",
                request_id,
                f"Permission: {permission}"
            )

            connection.commit()

            flash("Access request submitted successfully.", "success")

        except Exception as error:

            connection.rollback()
            print("Send request error:", error)

            flash("Unable to submit access request.", "error")

        finally:
            cursor.close()
            connection.close()

        return redirect(url_for("my_requests"))

    return render_template(
        "send_request.html",
        databases=available_databases
    )


# =========================================================
# 10. MY REQUESTS
# =========================================================

@app.route("/my-requests")
def my_requests():

    if not login_required():
        return redirect(url_for("login"))

    requests_list = fetch_all(
        """
        SELECT
            ar.*,
            gd.name AS database_name
        FROM access_requests ar
        LEFT JOIN governed_databases gd
            ON ar.database_id = gd.database_id
        WHERE ar.user_id = %s
        ORDER BY ar.requested_at DESC
        """,
        (session["user_id"],)
    )

    return render_template(
        "my_requests.html",
        requests=requests_list
    )


# =========================================================
# 11. RECEIVED REQUESTS
# =========================================================

@app.route("/received-requests")
def received_requests():

    if not admin_required():
        return redirect(url_for("dashboard"))

    requests_list = fetch_all(
        """
        SELECT
            ar.*,
            u.full_name,
            u.username,
            gd.name AS database_name
        FROM access_requests ar
        LEFT JOIN users u
            ON ar.user_id = u.user_id
        LEFT JOIN governed_databases gd
            ON ar.database_id = gd.database_id
        ORDER BY ar.requested_at DESC
        """
    )

    return render_template(
        "received_requests.html",
        requests=requests_list
    )


# =========================================================
# 12. APPROVE OR REJECT REQUEST
# =========================================================

@app.route(
    "/review-request/<int:request_id>",
    methods=["POST"]
)
def review_request(request_id):

    if not admin_required():
        return redirect(url_for("dashboard"))

    action = request.form.get("action", "").strip().capitalize()

    review_note = request.form.get(
        "review_note",
        ""
    ).strip()

    if action not in ("Approved", "Rejected"):
        flash("Invalid review action.", "error")
        return redirect(url_for("received_requests"))

    connection = get_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("received_requests"))

    cursor = connection.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT *
            FROM access_requests
            WHERE request_id = %s
            FOR UPDATE
            """,
            (request_id,)
        )

        access_request = cursor.fetchone()

        if not access_request:

            flash("Request not found.", "error")

        elif access_request["status"] != "Pending":

            flash("This request has already been reviewed.", "error")

        else:

            cursor.execute(
                """
                UPDATE access_requests
                SET
                    status = %s,
                    reviewed_by = %s,
                    reviewed_at = NOW(),
                    review_note = %s
                WHERE request_id = %s
                """,
                (
                    action,
                    session["username"],
                    review_note,
                    request_id
                )
            )

            if action == "Approved":

                expires_at = None

                if access_request["access_type"] == "Temporary":
                    expires_at = access_request["requested_until"]

                cursor.execute(
                    """
                    INSERT INTO access_grants
                    (
                        request_id,
                        user_id,
                        database_id,
                        permission_level,
                        access_type,
                        expires_at,
                        status
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, 'Active')
                    """,
                    (
                        access_request["request_id"],
                        access_request["user_id"],
                        access_request["database_id"],
                        access_request["permission_level"],
                        access_request["access_type"],
                        expires_at
                    )
                )

            write_audit(
                cursor,
                f"Request {action}",
                "Access Request",
                request_id,
                review_note
            )

            connection.commit()

            flash(
                f"Request {action.lower()} successfully.",
                "success"
            )

    except Exception as error:

        connection.rollback()
        print("Review request error:", error)

        flash("Unable to review request.", "error")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("received_requests"))


# =========================================================
# 13. ACCESS GRANTS
# =========================================================

@app.route("/access-grants")
def access_grants():

    if not login_required():
        return redirect(url_for("login"))

    if admin_required():

        grants = fetch_all(
            """
            SELECT
                ag.*,
                u.full_name,
                u.username,
                gd.name AS database_name
            FROM access_grants ag
            LEFT JOIN users u
                ON ag.user_id = u.user_id
            LEFT JOIN governed_databases gd
                ON ag.database_id = gd.database_id
            ORDER BY ag.granted_at DESC
            """
        )

    else:

        grants = fetch_all(
            """
            SELECT
                ag.*,
                gd.name AS database_name
            FROM access_grants ag
            LEFT JOIN governed_databases gd
                ON ag.database_id = gd.database_id
            WHERE ag.user_id = %s
            ORDER BY ag.granted_at DESC
            """,
            (session["user_id"],)
        )

    return render_template(
        "access_grants.html",
        grants=grants
    )


# =========================================================
# 14. REVOKE ACCESS GRANT
# =========================================================

@app.route(
    "/revoke-grant/<int:grant_id>",
    methods=["POST"]
)
def revoke_grant(grant_id):

    if not admin_required():
        return redirect(url_for("dashboard"))

    connection = get_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("access_grants"))

    cursor = connection.cursor()

    try:

        cursor.execute(
            """
            UPDATE access_grants
            SET
                status = 'Revoked',
                revoked_at = NOW(),
                revoked_by = %s
            WHERE grant_id = %s
              AND status = 'Active'
            """,
            (
                session["username"],
                grant_id
            )
        )

        if cursor.rowcount:

            write_audit(
                cursor,
                "Access grant revoked",
                "Access Grant",
                grant_id
            )

            connection.commit()
            flash("Access grant revoked successfully.", "success")

        else:

            connection.rollback()
            flash("Active access grant not found.", "error")

    except Exception as error:

        connection.rollback()
        print("Revoke grant error:", error)

        flash("Unable to revoke access grant.", "error")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("access_grants"))


# =========================================================
# 15. SECURITY RISKS
# =========================================================

@app.route("/security-risks")
def security_risks():

    if not login_required():
        return redirect(url_for("login"))

    risks = fetch_all(
        """
        SELECT
            sr.*,
            u.full_name,
            gd.name AS database_name
        FROM security_risks sr
        LEFT JOIN users u
            ON sr.user_id = u.user_id
        LEFT JOIN governed_databases gd
            ON sr.database_id = gd.database_id
        ORDER BY sr.created_at DESC
        """
    )

    return render_template(
        "security_risks.html",
        risks=risks
    )


# =========================================================
# 16. AUDIT LOGS
# =========================================================

@app.route("/audit-logs")
def audit_logs():

    if not admin_required():
        return redirect(url_for("dashboard"))

    logs = fetch_all(
        """
        SELECT
            log_id,
            actor,
            action,
            entity_type,
            entity_id,
            details,
            created_at
        FROM audit_logs
        ORDER BY created_at DESC
        """
    )

    return render_template(
        "audit_logs.html",
        logs=logs
    )


# =========================================================
# 17. SETTINGS
# =========================================================

@app.route("/settings")
def settings():

    if not login_required():
        return redirect(url_for("login"))

    account = fetch_one(
        """
        SELECT
            user_id,
            full_name,
            username,
            email,
            role,
            status
        FROM users
        WHERE user_id = %s
        """,
        (session["user_id"],)
    )

    all_users = []
    departments = []

    if admin_required():

        all_users = fetch_all(
            """
            SELECT
                u.user_id,
                u.full_name,
                u.username,
                u.email,
                u.department_id,
                u.job_title,
                u.role,
                u.status,
                d.name AS department_name
            FROM users u
            LEFT JOIN departments d
                ON u.department_id = d.department_id
            ORDER BY u.user_id DESC
            """
        )

        departments = fetch_all(
            """
            SELECT department_id, name
            FROM departments
            ORDER BY name
            """
        )

    return render_template(
        "settings.html",
        account=account,
        users=all_users,
        departments=departments
    )


# =========================================================
# 18. ADD USER - ADMIN
# =========================================================

@app.route("/admin/add-user", methods=["POST"])
def add_user():

    if not admin_required():
        return redirect(url_for("dashboard"))

    full_name = request.form.get("full_name", "").strip()
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip()
    department_id = request.form.get("department_id") or None
    job_title = request.form.get("job_title", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "User")

    if not all([
        full_name,
        username,
        email,
        job_title,
        password
    ]):
        flash("Please complete all required fields.", "error")
        return redirect(url_for("settings"))

    if len(password) < 8:
        flash("Password must contain at least 8 characters.", "error")
        return redirect(url_for("settings"))

    if role not in ("Admin", "User"):
        flash("Invalid user role.", "error")
        return redirect(url_for("settings"))

    connection = get_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("settings"))

    cursor = connection.cursor()

    try:

        cursor.execute(
            """
            INSERT INTO users
            (
                full_name,
                username,
                email,
                department_id,
                job_title,
                password_hash,
                role,
                status
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, 'Active')
            """,
            (
                full_name,
                username,
                email,
                department_id,
                job_title,
                generate_password_hash(password),
                role
            )
        )

        new_user_id = cursor.lastrowid

        write_audit(
            cursor,
            "User created",
            "User",
            new_user_id,
            f"Username: {username}"
        )

        connection.commit()

        flash("New user added successfully.", "success")

    except Exception as error:

        connection.rollback()
        print("Add user error:", error)

        flash("Unable to add user. Check the username, email and department.", "error")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("settings"))


# =========================================================
# 19. CHANGE USER ROLE - ADMIN
# =========================================================

@app.route(
    "/admin/change-role/<int:user_id>",
    methods=["POST"]
)
def change_role(user_id):

    if not admin_required():
        return redirect(url_for("dashboard"))

    new_role = request.form.get("role")

    if new_role not in ("Admin", "User"):
        flash("Invalid role.", "error")
        return redirect(url_for("settings"))

    if user_id == session["user_id"] and new_role != "Admin":
        flash("You cannot remove your own Admin role.", "error")
        return redirect(url_for("settings"))

    connection = get_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("settings"))

    cursor = connection.cursor()

    try:

        cursor.execute(
            """
            UPDATE users
            SET role = %s
            WHERE user_id = %s
            """,
            (new_role, user_id)
        )

        if cursor.rowcount:

            write_audit(
                cursor,
                "User role changed",
                "User",
                user_id,
                f"New role: {new_role}"
            )

            connection.commit()
            flash("User role updated successfully.", "success")

        else:

            connection.rollback()
            flash("User not found or role unchanged.", "error")

    except Exception as error:

        connection.rollback()
        print("Change role error:", error)

        flash("Unable to change user role.", "error")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("settings"))


# =========================================================
# 20. CHANGE USER STATUS - ADMIN
# =========================================================

@app.route(
    "/admin/change-status/<int:user_id>",
    methods=["POST"]
)
def change_status(user_id):

    if not admin_required():
        return redirect(url_for("dashboard"))

    new_status = request.form.get("status")

    if new_status not in ("Active", "Inactive"):
        flash("Invalid account status.", "error")
        return redirect(url_for("settings"))

    if user_id == session["user_id"] and new_status == "Inactive":
        flash("You cannot deactivate your own account.", "error")
        return redirect(url_for("settings"))

    connection = get_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("settings"))

    cursor = connection.cursor()

    try:

        cursor.execute(
            """
            UPDATE users
            SET status = %s
            WHERE user_id = %s
            """,
            (new_status, user_id)
        )

        if cursor.rowcount:

            write_audit(
                cursor,
                "User status changed",
                "User",
                user_id,
                f"New status: {new_status}"
            )

            connection.commit()
            flash("User status updated successfully.", "success")

        else:

            connection.rollback()
            flash("User not found or status unchanged.", "error")

    except Exception as error:

        connection.rollback()
        print("Change status error:", error)

        flash("Unable to update user status.", "error")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("settings"))


# =========================================================
# 21. RESET USER PASSWORD - ADMIN
# =========================================================

@app.route(
    "/admin/reset-password/<int:user_id>",
    methods=["POST"]
)
def reset_password(user_id):

    if not admin_required():
        return redirect(url_for("dashboard"))

    new_password = request.form.get("new_password", "")

    if len(new_password) < 8:
        flash("Password must contain at least 8 characters.", "error")
        return redirect(url_for("settings"))

    connection = get_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("settings"))

    cursor = connection.cursor()

    try:

        cursor.execute(
            """
            UPDATE users
            SET password_hash = %s
            WHERE user_id = %s
            """,
            (
                generate_password_hash(new_password),
                user_id
            )
        )

        if cursor.rowcount:

            write_audit(
                cursor,
                "User password reset",
                "User",
                user_id
            )

            connection.commit()
            flash("Password reset successfully.", "success")

        else:

            connection.rollback()
            flash("User not found.", "error")

    except Exception as error:

        connection.rollback()
        print("Reset password error:", error)

        flash("Unable to reset password.", "error")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("settings"))


# =========================================================
# 22. EXPIRE TEMPORARY GRANTS - ADMIN
# =========================================================

@app.route(
    "/security/expire-grants",
    methods=["POST"]
)
def expire_grants():

    if not admin_required():
        return redirect(url_for("dashboard"))

    connection = get_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("security_risks"))

    cursor = connection.cursor()

    try:

        cursor.execute(
            """
            UPDATE access_grants
            SET status = 'Expired'
            WHERE access_type = 'Temporary'
              AND expires_at IS NOT NULL
              AND expires_at < NOW()
              AND status = 'Active'
            """
        )

        expired_count = cursor.rowcount

        write_audit(
            cursor,
            "Temporary grants expired",
            "Access Grant",
            None,
            f"Expired grants: {expired_count}"
        )

        connection.commit()

        flash(
            f"{expired_count} expired grants updated.",
            "success"
        )

    except Exception as error:

        connection.rollback()
        print("Expire grants error:", error)

        flash("Unable to expire temporary grants.", "error")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("security_risks"))


# =========================================================
# 23. LOGOUT
# =========================================================

@app.route("/logout")
def logout():

    session.clear()

    flash("You have been logged out.", "success")

    return redirect(url_for("login"))


# =========================================================
# 24. RUN APPLICATION
# =========================================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
