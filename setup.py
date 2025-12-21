"""
Quick setup script for NIDS
Run this to initialize the database and verify setup
"""

import os
import sys
from models.db import Database

def main():
    print("=" * 50)
    print("NIDS Setup Script")
    print("=" * 50)
    
    # Get database credentials
    print("\nEnter MySQL credentials:")
    host = input("Host [localhost]: ").strip() or "localhost"
    user = input("User [root]: ").strip() or "root"
    password = input("Password: ").strip()
    database = input("Database [nids_db]: ").strip() or "nids_db"
    port = input("Port [3306]: ").strip() or "3306"
    
    # Connect to database
    print("\nConnecting to database...")
    db = Database(host=host, user=user, password=password, database=database, port=int(port))
    
    if not db.connect():
        print("❌ Failed to connect to database!")
        print("Please ensure MySQL is running and credentials are correct.")
        sys.exit(1)
    
    print("✅ Database connection successful!")
    
    # Check if tables exist
    print("\nChecking database schema...")
    tables = ['admins', 'alerts', 'traffic_stats', 'system_settings', 'alert_state']
    missing_tables = []
    
    for table in tables:
        result = db.execute_query(f"SHOW TABLES LIKE '{table}'", fetch=True)
        if not result:
            missing_tables.append(table)
    
    if missing_tables:
        print(f"❌ Missing tables: {', '.join(missing_tables)}")
        print("Please run: mysql -u root -p < db/schema.sql")
        sys.exit(1)
    
    print("✅ All tables exist!")
    
    # Check admin user
    print("\nChecking admin user...")
    admin = db.get_admin_by_username('admin')
    if admin:
        print(f"✅ Admin user exists: {admin['username']}")
    else:
        print("⚠️ Admin user not found. Please run db/schema.sql")
    
    # Check ML models
    print("\nChecking ML models...")
    model_files = [
        'models/ThreatDeployModel.pkl',
        'models/DDoSDeployModel.pkl',
        'models/Scaler_Threat_Deploy.pkl',
        'models/Scaler_DDoS_Deploy.pkl'
    ]
    
    missing_models = []
    for model_file in model_files:
        if not os.path.exists(model_file):
            missing_models.append(model_file)
    
    if missing_models:
        print(f"⚠️ Missing model files: {', '.join(missing_models)}")
    else:
        print("✅ All ML models found!")
    
    # Check PCAP files
    print("\nChecking PCAP files...")
    if os.path.exists('pcaps/synflood.pcap'):
        print("✅ PCAP file found: pcaps/synflood.pcap")
    else:
        print("⚠️ PCAP file not found: pcaps/synflood.pcap (optional for simulation)")
    
    print("\n" + "=" * 50)
    print("Setup check complete!")
    print("=" * 50)
    print("\nTo start the application:")
    print("  python app.py")
    print("\nDefault admin credentials:")
    print("  Username: admin")
    print("  Password: admin123")
    print("=" * 50)

if __name__ == '__main__':
    main()

