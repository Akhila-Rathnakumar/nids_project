# How to Run the NIDS Application

## Quick Start

### Option 1: Using PowerShell (Recommended)

1. **Open PowerShell** in the project directory (`C:\Users\abhis\Desktop\NDS2`)

2. **Activate the virtual environment** (if you have one):
   ```powershell
   .\nds_env\Scripts\Activate.ps1
   ```

3. **Run the application**:
   ```powershell
   python app.py
   ```

### Option 2: Using Command Prompt (CMD)

1. **Open Command Prompt** in the project directory

2. **Activate the virtual environment** (if you have one):
   ```cmd
   nds_env\Scripts\activate.bat
   ```

3. **Run the application**:
   ```cmd
   python app.py
   ```

### Option 3: Direct Python (if no virtual environment)

Simply run:
```powershell
python app.py
```

## What You'll See

When you run the application, you should see output like:

```
==================================================
Network Intrusion Detection System (NIDS)
==================================================
Starting Flask application...
Database: nids_db@localhost
==================================================
🟣 Auto-starting simulation mode with pcaps/synflood.pcap
 * Serving Flask app 'app'
 * Debug mode: on
WARNING: This is a development server. Do not use it in a production deployment.
 * Running on all addresses (0.0.0.0)
 * Running on http://127.0.0.1:5000
 * Running on http://[your-ip]:5000
Press CTRL+C to quit
```

## Accessing the Application

Once running, open your web browser and go to:

- **Main Dashboard**: http://localhost:5000
- **Admin Panel**: http://localhost:5000/admin/login
  - Username: `admin`
  - Password: `admin123`

## Stopping the Application

Press `CTRL+C` in the terminal to stop the server.

## Troubleshooting

### If you get "Module not found" errors:
- Make sure you've activated the virtual environment
- Install dependencies: `pip install -r requirements.txt`

### If you get database connection errors:
- The app will still run, but database features won't work
- To fix: Start MySQL server and run `python setup_database_auto.py`

### If port 5000 is already in use:
- Stop any other application using port 5000
- Or modify `app.py` line 386 to use a different port (e.g., `port=5001`)

