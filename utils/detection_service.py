"""
Two-Stage ML Detection Service
Stage 1: Threat Detection
Stage 2: DDoS Prediction (only if threat detected)
"""

import time
from typing import Dict, Tuple, Optional
from inference.threat_inference import predict_threat
from inference.ddos_inference import predict_ddos
from models.db import Database
from utils.email_service import EmailService

class DetectionService:
    """Two-stage ML detection with state management"""
    
    def __init__(self, db: Database, email_service: EmailService):
        self.db = db
        self.email_service = email_service
        
        self.current_state = 'NORMAL'
        self.last_state_change = time.time()
        
        # FIX: Removed "if self.db.connection" checks. 
        # The db.get_setting() method now handles the pool automatically.
        try:
            threat_setting = self.db.get_setting('threat_threshold', '0.7')
            ddos_setting = self.db.get_setting('ddos_threshold', '0.5')
        except:
            threat_setting = '0.7'
            ddos_setting = '0.5'

        self.threat_threshold = float(threat_setting)
        self.ddos_threshold = float(ddos_setting)
        
        self.threat_hold_time = 3.0
        self.last_threat_time = 0.0
    
    def process_flow(self, flow: Dict, aggregate_info: Dict = None) -> Dict:
        now = time.time()
        
        # STAGE 1: Threat Detection
        threat_score_raw = predict_threat(flow, return_score=True)
        threat_score = float(threat_score_raw)
        is_threat = threat_score >= self.threat_threshold
        
        if is_threat:
            self.last_threat_time = now
        
        threat_active = (now - self.last_threat_time) <= self.threat_hold_time
        
        # STAGE 2: DDoS Prediction
        ddos_score = 0.0
        is_ddos = False
        
        if threat_active:
            ddos_prediction = predict_ddos(flow)
            ddos_score = float(ddos_prediction)
            
            if aggregate_info and aggregate_info.get('flow_count', 0) >= 50:
                ddos_score = 1.0
            
            is_ddos = ddos_score >= self.ddos_threshold
        
        # State transition
        new_state = self._determine_state(threat_active, is_ddos)
        state_changed = new_state != self.current_state
        
        if state_changed:
            self._handle_state_change(self.current_state, new_state, flow, 
                                      threat_score, ddos_score, aggregate_info)
            self.current_state = new_state
            self.last_state_change = now
        
        severity = self._calculate_severity(threat_score, ddos_score, aggregate_info)
        
        return {
            'state': self.current_state,
            'state_changed': state_changed,
            'threat_score': threat_score,
            'ddos_score': ddos_score,
            'severity': severity,
            'flow': flow,
            'aggregate': aggregate_info
        }
    
    def _determine_state(self, threat_active: bool, is_ddos: bool) -> str:
        if is_ddos:
            return 'DDOS'
        elif threat_active:
            return 'THREAT'
        else:
            return 'NORMAL'
    
    def _calculate_severity(self, threat_score: float, ddos_score: float,
                            aggregate_info: Optional[Dict]) -> str:
        if ddos_score >= 0.8 or (aggregate_info and aggregate_info.get('flow_count', 0) >= 100):
            return 'HIGH'
        elif ddos_score >= 0.5 or threat_score >= 0.85:
            return 'HIGH'
        elif threat_score >= 0.75 or (aggregate_info and aggregate_info.get('flow_count', 0) >= 50):
            return 'MEDIUM'
        else:
            return 'LOW'
    
    def _handle_state_change(self, old_state: str, new_state: str, flow: Dict,
                             threat_score: float, ddos_score: float,
                             aggregate_info: Optional[Dict]):
        if new_state == 'NORMAL':
            if hasattr(self.email_service, 'send_state_clear'):
                self.email_service.send_state_clear(old_state)
            return
        
        alert_type = 'DDOS' if new_state == 'DDOS' else 'THREAT'
        severity = self._calculate_severity(threat_score, ddos_score, aggregate_info)
        
        details = {
            'src_ip': flow.get('src_ip'),
            'dst_ip': flow.get('dst_ip'),
            'threat_score': threat_score,
            'ddos_score': ddos_score,
            'flow_count': aggregate_info.get('flow_count') if aggregate_info else None,
            'packet_count': flow.get('packet_count'),
            'byte_count': flow.get('byte_count'),
            'protocol': flow.get('protocol'),
            'message': f"State changed from {old_state} to {new_state}"
        }
        
        # Use insert_alert (from fixed db.py) instead of create_alert
        if hasattr(self.db, 'insert_alert'):
            self.db.insert_alert(
                alert_type=alert_type,
                severity=severity,
                src_ip=details['src_ip'],
                dst_ip=details['dst_ip'],
                threat_score=threat_score,
                ddos_score=ddos_score,
                flow_count=details['flow_count'],
                packet_count=details['packet_count'],
                byte_count=details['byte_count'],
                protocol=details['protocol'],
                message=details['message']
            )
        
        # Email Alert
        try:
            detection_mode = self.db.get_setting('detection_mode', 'simulation')
            if detection_mode == 'live':
                self.email_service.send_alert(alert_type, severity, details)
        except Exception as e:
            print(f"Email Alert Trigger Error: {e}")
    
    def get_current_state(self) -> str:
        return self.current_state
    
    def reset_state(self):
        self.current_state = 'NORMAL'
        self.last_threat_time = 0.0
        self.last_state_change = time.time()