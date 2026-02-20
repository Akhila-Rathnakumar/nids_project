from utils.email_service import EmailService

try:
    print("Testing Email Alert System...")
    service = EmailService()
    
    # Bypass cooldown for the manual test
    service.last_sent_time = 0 
    
    success = service.send_alert(
        event_type="ML_DDOS",
        risk_level="CRITICAL",
        source_ip="45.33.12.99",
        message="This is a manual testing execution verifying that the SMTP configuration works from the NIDS backend."
    )
    
    if success:
        print("✅ SUCCESS: Email relayed to SMTP server.")
    else:
        print("❌ FAILED: Email service returned false.")
except Exception as e:
    print(f"Exception: {e}")
