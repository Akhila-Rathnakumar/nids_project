"""
Database Setup Script
Creates database and tables using mysql-connector-python
"""

import mysql.connector
from mysql.connector import Error
import os

def setup_database():
    print("=" * 50)
    print("NIDS Database Setup")
    print("=" * 50)
    
    # Get database credentials
    print("\nEnter MySQL credentials:")
    host = input("Host [localhost]: ").strip() or "localhost"
    user = input("User [root]: ").strip() or "root"
    password = input("Password: ").strip()
    port = input("Port [3306]: ").strip() or "3306"
    
    try:
        # Connect to MySQL server (without database)
        print("\nConnecting to MySQL server...")
        connection = mysql.connector.connect(
            host=host,
            user=user,
            password=password,
            port=int(port)
        )
        
        if connection.is_connected():
            print("✅ Connected to MySQL server")
            cursor = connection.cursor()
            
            # Read schema file
            print("\nReading schema file...")
            schema_path = os.path.join('db', 'schema.sql')
            
            if not os.path.exists(schema_path):
                print(f"❌ Schema file not found: {schema_path}")
                return False
            
            with open(schema_path, 'r', encoding='utf-8') as f:
                schema_sql = f.read()
            
            # Split by semicolons and execute each statement
            print("Creating database and tables...")
            statements = schema_sql.split(';')
            
            for statement in statements:
                statement = statement.strip()
                if statement and not statement.startswith('--') and not statement.startswith('/*'):
                    try:
                        cursor.execute(statement)
                        connection.commit()
                    except Error as e:
                        # Ignore errors for existing objects
                        if "already exists" not in str(e).lower() and "duplicate" not in str(e).lower():
                            print(f"⚠️ Warning: {e}")
            
            print("✅ Database setup complete!")
            
            # Verify tables
            print("\nVerifying tables...")
            cursor.execute("USE nids_db")
            cursor.execute("SHOW TABLES")
            tables = cursor.fetchall()
            
            expected_tables = ['admins', 'alerts', 'traffic_stats', 'system_settings', 'alert_state']
            found_tables = [table[0] for table in tables]
            
            for table in expected_tables:
                if table in found_tables:
                    print(f"  ✅ {table}")
                else:
                    print(f"  ❌ {table} (missing)")
            
            # Check admin user
            print("\nChecking admin user...")
            cursor.execute("SELECT username, email FROM admins WHERE username = 'admin'")
            admin = cursor.fetchone()
            if admin:
                print(f"  ✅ Admin user exists: {admin[0]} ({admin[1]})")
            else:
                print("  ⚠️ Admin user not found")
            
            cursor.close()
            connection.close()
            print("\n" + "=" * 50)
            print("Database setup successful!")
            print("=" * 50)
            print("\nDefault admin credentials:")
            print("  Username: admin")
            print("  Password: admin123")
            print("\nYou can now run: python app.py")
            print("=" * 50)
            return True
            
    except Error as e:
        print(f"\n❌ Database setup error: {e}")
        print("\nTroubleshooting:")
        print("1. Ensure MySQL server is running")
        print("2. Check your credentials")
        print("3. Verify MySQL user has CREATE DATABASE privileges")
        return False
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")
        return False

if __name__ == '__main__':
    setup_database()

