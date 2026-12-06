import sqlite3
from flask import Flask, request, jsonify
app = Flask(__name__)
Secret_key="jbv6CfAEzj4almHPW6H9"
def database(idd,username,permission):
    conn = sqlite3.connect("users.db")
    c = conn.cursor()
    query = "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, permission TEXT)"
    c.execute(query)
    query = f"INSERT OR IGNORE INTO users (id, username, permission) VALUES ('{idd}', '{username}', '{permission}')"
    c.execute(query)    	
    conn.commit()
    conn.close()
@app.route("/")
def index():
    return jsonify({"status": "running","branch":"vulnerable"})
@app.route("/user")
def get_user():
    username = request.args.get("username", "")
    conn = sqlite3.connect("users.db")
    c = conn.cursor()
    query = f"SELECT id, username, permission FROM users WHERE username = '{username}'"
    c.execute(query)
    row = c.fetchone()
    conn.close()
    if row:
        return jsonify({"id": row[0], "username": row[1], "permission": row[2]})
    return jsonify({"error": "User not found"}), 404
    
idd = "4827159306"
username = "Walter White"
perm = "administrator"
database(idd ,username ,perm)
app.run(host = "0.0.0.0" ,port = 5000 ,debug = True)