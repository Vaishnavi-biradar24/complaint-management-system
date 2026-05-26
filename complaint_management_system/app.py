from flask import Flask, jsonify, request
from flask_cors import CORS
import pymysql
import bcrypt
import jwt
import datetime
from functools import wraps

app = Flask(__name__)
CORS(app)

# SECRET KEY FOR JWT
app.config['SECRET_KEY'] = 'mysecretkey'


# =========================
# DATABASE CONNECTION
# =========================
def get_connection():
    return pymysql.connect(
        host="localhost",
        user="root",
        password="your_mysql_password",   # your MySQL password
        database="complaint_db"
    )


# =========================
# TOKEN VERIFICATION
# =========================
def token_required(f):

    @wraps(f)
    def decorated(*args, **kwargs):

        token = request.headers.get('Authorization')

        if not token:
            return jsonify({
                "message": "Token is missing"
            }), 401

        try:
            jwt.decode(
                token,
                app.config['SECRET_KEY'],
                algorithms=['HS256']
            )

        except:
            return jsonify({
                "message": "Invalid token"
            }), 401

        return f(*args, **kwargs)

    return decorated


# =========================
# HOME ROUTE
# =========================
@app.route('/')
def home():
    return "Complaint Management API is running"


# =========================
# REGISTER API
# =========================
@app.route('/register', methods=['POST'])
def register():

    data = request.get_json()

    # CHECK IF DATA EXISTS
    if not data:
        return jsonify({
            "error": "No data received"
        }), 400

    username = data.get('username')
    password = data.get('password')

    # CHECK EMPTY FIELDS
    if not username or not password:
        return jsonify({
            "error": "Username and password are required"
        }), 400

    conn = get_connection()
    cursor = conn.cursor()

    # CHECK IF USER ALREADY EXISTS
    check_sql = "SELECT * FROM users WHERE username=%s"

    cursor.execute(check_sql, (username,))

    existing_user = cursor.fetchone()

    if existing_user:
        conn.close()

        return jsonify({
            "message": "Username already exists"
        }), 409

    # HASH PASSWORD
    hashed_password = bcrypt.hashpw(
        password.encode('utf-8'),
        bcrypt.gensalt()
    )

    # INSERT USER
    sql = """
    INSERT INTO users (username, password)
    VALUES (%s, %s)
    """

    cursor.execute(sql, (
        username,
        hashed_password.decode('utf-8')
    ))

    conn.commit()
    conn.close()

    return jsonify({
        "message": "User registered successfully"
    })


# =========================
# LOGIN API
# =========================
@app.route('/login', methods=['POST'])
def login():

    data = request.get_json()

    # CHECK IF DATA EXISTS
    if not data:
        return jsonify({
            "error": "No data received"
        }), 400

    username = data.get('username')
    password = data.get('password')

    # CHECK EMPTY FIELDS
    if not username or not password:
        return jsonify({
            "error": "Username and password are required"
        }), 400

    conn = get_connection()
    cursor = conn.cursor()

    # GET USER BY USERNAME
    sql = "SELECT * FROM users WHERE username=%s"

    cursor.execute(sql, (username,))

    user = cursor.fetchone()

    conn.close()

    # CHECK PASSWORD
    if user and bcrypt.checkpw(
        password.encode('utf-8'),
        user[2].encode('utf-8')
    ):

        # GENERATE JWT TOKEN
        token = jwt.encode({
            'username': username,
            'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=1)
        }, app.config['SECRET_KEY'], algorithm='HS256')

        return jsonify({
            "message": "Login successful",
            "token": token
        })

    else:
        return jsonify({
            "message": "Invalid username or password"
        }), 401


# =========================
# ADD COMPLAINT API
# =========================
@app.route('/add_complaint', methods=['POST'])
@token_required
def add_complaint():

    data = request.get_json()

    # CHECK DATA
    if not data:
        return jsonify({
            "error": "No data received"
        }), 400

    user_id = data.get('user_id')
    title = data.get('title')
    description = data.get('description')

    # CHECK EMPTY FIELDS
    if not user_id or not title or not description:
        return jsonify({
            "error": "All fields are required"
        }), 400

    conn = get_connection()
    cursor = conn.cursor()

    sql = """
    INSERT INTO complaints (user_id, title, description)
    VALUES (%s, %s, %s)
    """

    cursor.execute(sql, (
        user_id,
        title,
        description
    ))

    conn.commit()
    conn.close()

    return jsonify({
        "message": "Complaint added successfully"
    })


# =========================
# VIEW COMPLAINTS API
# =========================
@app.route('/view_complaints', methods=['GET'])
@token_required
def view_complaints():

    conn = get_connection()

    cursor = conn.cursor(
        pymysql.cursors.DictCursor
    )

    sql = "SELECT * FROM complaints"

    cursor.execute(sql)

    complaints = cursor.fetchall()

    conn.close()

    return jsonify(complaints)


# =========================
# UPDATE COMPLAINT STATUS API
# =========================
@app.route('/update_status', methods=['PUT'])
@token_required
def update_status():

    data = request.get_json()

    # CHECK DATA
    if not data:
        return jsonify({
            "error": "No data received"
        }), 400

    complaint_id = data.get('id')
    status = data.get('status')

    # CHECK EMPTY FIELDS
    if not complaint_id or not status:
        return jsonify({
            "error": "Complaint ID and status are required"
        }), 400

    conn = get_connection()
    cursor = conn.cursor()

    sql = """
    UPDATE complaints
    SET status=%s
    WHERE id=%s
    """

    cursor.execute(sql, (
        status,
        complaint_id
    ))

    conn.commit()
    conn.close()

    return jsonify({
        "message": "Complaint status updated successfully"
    })


# =========================
# DELETE COMPLAINT API
# =========================
@app.route('/delete_complaint', methods=['DELETE'])
@token_required
def delete_complaint():

    data = request.get_json()

    # CHECK DATA
    if not data:
        return jsonify({
            "error": "No data received"
        }), 400

    complaint_id = data.get('id')

    # CHECK EMPTY FIELD
    if not complaint_id:
        return jsonify({
            "error": "Complaint ID is required"
        }), 400

    conn = get_connection()
    cursor = conn.cursor()

    sql = "DELETE FROM complaints WHERE id=%s"

    cursor.execute(sql, (complaint_id,))

    conn.commit()
    conn.close()

    return jsonify({
        "message": "Complaint deleted successfully"
    })


# =========================
# RUN FLASK APP
# =========================
if __name__ == "__main__":
    app.run(debug=True)