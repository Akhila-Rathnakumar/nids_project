"""
Database Setup Script (Non-Interactive)
Creates database and tables with default credentials
Modify the connection settings below if needed
"""

import mysql.connector
from mysql.connector import Error
import os

def setup_database():
    print("=" * 50)
    print("NIDS Database Setup (Auto)")
    print("=" * 50)
    
    # Default connection settings (modify if needed)
    config = {
        'host': 'localhost',
        'user': 'root',
        'password': '',  # Change this to your MySQL password
        'port': 3306
    }
    
    # Try to get from environment or use defaults
    config['host'] = os.environ.get('DB_HOST', config['host'])
    config['user'] = os.environ.get('DB_USER', config['user'])
    config['password'] = os.environ.get('DB_PASSWORD', config['password'])
    
    print(f"\nUsing MySQL connection:")
    print(f"  Host: {config['host']}")
    print(f"  User: {config['user']}")
    print(f"  Port: {config['port']}")
    
    if not config['password']:
        print("  [WARNING] No password set. Using empty password.")
        print("  Set DB_PASSWORD environment variable or modify this script if needed.")
    
    try:
        # Connect to MySQL server (without database)
        print("\nConnecting to MySQL server...")
        connection = mysql.connector.connect(
            host=config['host'],
            user=config['user'],
            password=config['password'],
            port=config['port']
        )
        
        if connection.is_connected():
            print("[OK] Connected to MySQL server")
            cursor = connection.cursor()
            
            # Read schema file
            print("\nReading schema file...")
            schema_path = os.path.join('db', 'schema.sql')
            
            if not os.path.exists(schema_path):
                print(f"[ERROR] Schema file not found: {schema_path}")
                return False
            
            with open(schema_path, 'r', encoding='utf-8') as f:
                schema_sql = f.read()
            
            # Split by semicolons and execute each statement
            print("Creating database and tables...")
            statements = schema_sql.split(';')
            
            executed = 0
            for statement in statements:
                statement = statement.strip()
                # Skip comments and empty statements
                if statement and not statement.startswith('--') and not statement.startswith('/*'):
                    # Skip USE statement if database doesn't exist yet
                    if statement.upper().startswith('USE ') and 'nids_db' in statement:
                        # Try to use the database, create if needed
                        try:
                            cursor.execute(statement)
                        except Error:
                            pass  # Database will be created by CREATE DATABASE
                        continue
                    
                    try:
                        cursor.execute(statement)
                        connection.commit()
                        executed += 1
                    except Error as e:
                        # Ignore errors for existing objects
                        error_msg = str(e).lower()
                        if "already exists" in error_msg or "duplicate" in error_msg:
                            pass  # Expected for re-runs
                        else:
                            print(f"⚠️ Warning executing statement: {e}")
                            print(f"   Statement: {statement[:50]}...")
            
            print(f"[OK] Executed {executed} statements")
            
            # Verify tables
            print("\nVerifying tables...")
            try:
                cursor.execute("USE nids_db")
                cursor.execute("SHOW TABLES")
                tables = cursor.fetchall()
                
                expected_tables = ['admins', 'alerts', 'traffic_stats', 'system_settings', 'alert_state']
                found_tables = [table[0] for table in tables]
                
                all_found = True
                for table in expected_tables:
                    if table in found_tables:
                        print(f"  [OK] {table}")
                    else:
                        print(f"  [MISSING] {table}")
                        all_found = False
                
                if not all_found:
                    print("\n[WARNING] Some tables are missing. Please check the schema file.")
                
                # Check admin user
                print("\nChecking admin user...")
                cursor.execute("SELECT username, email FROM admins WHERE username = 'admin'")
                admin = cursor.fetchone()
                if admin:
                    print(f"  [OK] Admin user exists: {admin[0]} ({admin[1]})")
                else:
                    print("  [WARNING] Admin user not found")
                
            except Error as e:
                print(f"[WARNING] Error verifying tables: {e}")
            
            cursor.close()
            connection.close()
            print("\n" + "=" * 50)
            print("Database setup complete!")
            print("=" * 50)
            print("\nDefault admin credentials:")
            print("  Username: admin")
            print("  Password: admin123")
            print("\nYou can now run: python app.py")
            print("=" * 50)
            return True
            
    except Error as e:
        print(f"\n[ERROR] Database setup error: {e}")
        print("\nTroubleshooting:")
        print("1. Ensure MySQL server is running")
        print("2. Check your credentials (modify this script or set environment variables)")
        print("   - DB_HOST (default: localhost)")
        print("   - DB_USER (default: root)")
        print("   - DB_PASSWORD (default: empty)")
        print("3. Verify MySQL user has CREATE DATABASE privileges")
        print("\nTo set password, run:")
        print("  $env:DB_PASSWORD='your_password'")
        print("  python setup_database_auto.py")
        return False
    except Exception as e:
        print(f"\n[ERROR] Unexpected error: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == '__main__':
    setup_database()

