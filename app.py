import os
from flask import Flask, request, session, redirect, url_for, render_template_string
from database import (
    initialize_database,
    register_user,
    verify_user,
    get_decrypted_data
)

app = Flask(__name__)

app.secret_key = os.environ.get("FLASK_SECRET", "temporary-development-secret")

AES_KEY = os.environ.get("AES_KEY")
print("AES key loaded:", AES_KEY is not None)
print("AES key length:", len(AES_KEY) if AES_KEY else 0)
CAPABILITY_CODE = os.environ.get("CAPABILITY_CODE", "583921")

print("Loaded capability code:", repr(CAPABILITY_CODE))


initialize_database()


PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>SQL Injection Security System</title>
    <style>
        body {
            font-family: Arial;
            background: #eef2f7;
            text-align: center;
            padding: 40px;
        }
        .box {
            background: white;
            padding: 25px;
            margin: auto;
            max-width: 450px;
            border-radius: 12px;
        }
        input, button {
            padding: 12px;
            margin: 8px;
            width: 85%;
        }
        button {
            background: #1769aa;
            color: white;
            border: none;
            cursor: pointer;
        }
    </style>
</head>
<body>
<div class="box">
    <h2>SQL Injection Security System</h2>
    <p>{{ message }}</p>
    {{ content|safe }}
</div>
</body>
</html>
"""


@app.route("/")
def home():
    content = """
    <a href="/register">Register</a><br><br>
    <a href="/login">Login</a>
    """

    return render_template_string(PAGE, message="Secure Cloud Data Protection", content=content)


@app.route("/register", methods=["GET", "POST"])
def register():
    message = ""

    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        sensitive_data = request.form["sensitive_data"]

        if not AES_KEY:
            return "AES_KEY environment variable is not configured.", 500

        success = register_user(
            username,
            password,
            sensitive_data,
            AES_KEY
        )

        if success:
            message = "Registration successful! Please login."
        else:
            message = "Username already exists."

    content = """
    <form method="POST">
        <input name="username" placeholder="Username" required>
        <input name="password" type="password" placeholder="Password" required>
        <input name="sensitive_data" placeholder="Private information" required>
        <button type="submit">Register Securely</button>
    </form>
    <a href="/login">Login</a>
    """

    return render_template_string(PAGE, message=message, content=content)


@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""

    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        user = verify_user(username, password)

        if user:
            session["username"] = user["username"]
            session["encrypted_data"] = user["sensitive_data"]
            return redirect(url_for("dashboard"))

        message = "Invalid username or password."

    content = """
    <form method="POST">
        <input name="username" placeholder="Username" required>
        <input name="password" type="password" placeholder="Password" required>
        <button type="submit">Login</button>
    </form>
    <a href="/register">Register</a>
    """

    return render_template_string(PAGE, message=message, content=content)


@app.route("/dashboard", methods=["GET", "POST"])
def dashboard():
    if "username" not in session:
        return redirect(url_for("login"))

    message = ""
    decrypted_data = ""

    if request.method == "POST":
        code = request.form.get("capability_code", "")

        if not CAPABILITY_CODE:
            message = "Capability code is not configured."
        elif code == CAPABILITY_CODE:
            try:
                decrypted_data = get_decrypted_data(
                    session["encrypted_data"],
                    AES_KEY
                )
                message = "Authorized access granted."
            except Exception:
                message = "Decryption failed."
        else:
            message = "Access denied: Invalid capability code."

    content = f"""
    <h3>Welcome {session['username']}</h3>

    <form method="POST">
        <input name="capability_code"
               type="password"
               placeholder="Enter capability code"
               required>
        <button type="submit">Access Protected Data</button>
    </form>

    <p>Protected information: {decrypted_data}</p>
    <a href="/logout">Logout</a>
    """

    return render_template_string(PAGE, message=message, content=content)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)