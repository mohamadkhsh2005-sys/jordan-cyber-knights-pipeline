import os
import sqlite3

password = "sharadqah"


def check_server_status(ip):
    os.system("ping -c 1" + ip)


def find_student_by_name(name):
    conn = sqlite3.connect("yarmouk.db")
    cursor = conn.cursor
    query = f"SELECT * FROM students WHERE name ='{name}'"
    cursor.execute(query)
    return cursor.fetchall()
from flask import Flask, render_template, request
import json
import os

app = Flask(__name__, template_folder='dashboard/templates', static_folder='dashboard/static')

# دالة مساعدة لقراءة الـ JSON
def load_json(filename):
    path = os.path.join('dashboard', 'mock_data', filename)
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)

@app.route('/')
def summary():
    return render_template('summary.html')

@app.route('/runs')
def runs():
    data = load_json('runs.json')
    runs_list = data['runs']
    
    # تطبيق الفلتر
    status_filter = request.args.get('status')
    if status_filter:
        runs_list = [r for r in runs_list if r['status'] == status_filter]
        
    return render_template('runs.html', runs=runs_list)
@app.route('/runs/<run_id>')
def run_details(run_id):
    data = load_json('run_details.json')
    # في مشروع حقيقي، بنبحث عن التشغيل بالـ run_id، بس هنا بنعرض البيانات الوهمية
    return render_template('run_details.html', run=data)

if __name__ == '__main__':
    app.run(debug=True)