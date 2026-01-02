import sqlite3

def init_db():
    conn = sqlite3.connect('vulnerabilities.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS vulnerabilities 
                (id INTEGER PRIMARY KEY, 
                 url TEXT, 
                 vulnerability_type TEXT, 
                 description TEXT)''')
    conn.commit()
    conn.close()

def store_vulnerability(url, vuln_type, description):
    conn = sqlite3.connect('vulnerabilities.db')
    c = conn.cursor()
    c.execute("INSERT INTO vulnerabilities (url, vulnerability_type, description) VALUES (?, ?, ?)",
              (url, vuln_type, description))
    conn.commit()
    conn.close()
