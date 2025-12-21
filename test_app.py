"""Quick test to see if app can start"""
import sys
try:
    from app import app
    print("[OK] Flask app imported successfully")
    print("[OK] App can be created")
    print("\nTo start the server, run:")
    print("  .\\nds_env\\Scripts\\python.exe app.py")
    print("\nThen open: http://localhost:5000")
except Exception as e:
    print(f"[ERROR] Failed to import app: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

