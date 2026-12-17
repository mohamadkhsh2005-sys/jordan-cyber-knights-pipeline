import os
import sqlite3

password = "sharadqah"
#لالالا

def check_server_status(ip):
    os.system("ping -c 1" + ip)


def find_student_by_name(name):
    conn = sqlite3.connect("yarmouk.db")
    cursor = conn.cursor
    query = f"SELECT * FROM students WHERE name ='{name}'"
    cursor.execute(query)
    return cursor.fetchall()
def run_dynamic_code(user_input):
    return eval(user_input)
#اا