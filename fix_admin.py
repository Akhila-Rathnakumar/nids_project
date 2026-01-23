"""Quick fix for admin credentials"""
import mysql.connector

try:
    conn = mysql.connector.connect(
        host='localhost',
        user='nids_user',
        password='akshaymysql@123',
        database='nids_db'
    )
    cursor = conn.cursor()
    
    # Insert or update admin user
    cursor.execute("""
        INSERT INTO admins (username, email, password_hash) 
        VALUES ('admin', 'admin@nids.local', 'admin123') 
        ON DUPLICATE KEY UPDATE password_hash='admin123'
    """)
    conn.commit()
    print("✅ Admin user created/updated")
    
    # Verify
    cursor.execute("SELECT username, password_hash FROM admins")
    for row in cursor.fetchall():
        print(f"  User: {row[0]}, Password: {row[1]}")
    
    cursor.close()
    conn.close()
except Exception as e:
    print(f"❌ Error: {e}")
