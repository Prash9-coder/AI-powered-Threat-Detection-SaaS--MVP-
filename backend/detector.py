import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import os
import joblib
from typing import List, Dict, Any, Union
import logging

logger = logging.getLogger(__name__)

class ThreatDetector:
    def __init__(self):
        # Configuration
        self.config = {
            'brute_force_threshold': 5,  # Failed attempts within time window
            'brute_force_window_minutes': 10,
            'burst_threshold': 10,  # Total failed attempts
            'rule_weights': {
                'brute_force': 70,
                'burst': 60, 
                'unusual_ip': 40,
                'suspicious_user': 30
            }
        }
        
        # Trusted IP mapping (in production, this would come from a database)
        self.trusted_ips = {
            'john.doe@company.com': ['192.168.1.50', '10.0.0.10'],
            'sarah.wilson@company.com': ['192.168.1.25', '10.0.0.25'], 
            'mike.johnson@company.com': ['192.168.1.50', '10.0.0.15'],
            'admin@company.com': ['192.168.1.1', '10.0.0.1']
        }
        
        # Load ML model if available
        self.ml_model = None
        self.ml_enabled = False
        self._load_ml_model()
    
    def _load_ml_model(self):
        """Load the trained ML model if available"""
        model_path = os.path.join('backend', 'model', 'isolation_forest.pkl')
        if os.path.exists(model_path):
            try:
                self.ml_model = joblib.load(model_path)
                self.ml_enabled = True
                logger.info("ML model loaded successfully")
            except Exception as e:
                logger.warning(f"Failed to load ML model: {e}")
        else:
            logger.info("No ML model found, using rule-based detection only")
    
    def detect_threats(self, data: Union[str, pd.DataFrame]) -> List[Dict[str, Any]]:
        """
        Main threat detection function
        
        Args:
            data: Either file path to CSV or pandas DataFrame
            
        Returns:
            List of detection results with risk scores and rule flags
        """
        # Load data
        if isinstance(data, str):
            df = pd.read_csv(data)
        else:
            df = data.copy()
        
        # Validate and clean data
        df = self._validate_and_clean_data(df)
        
        # Apply rule-based detection
        detections = self._apply_rule_based_detection(df)
        
        # Apply ML detection if enabled
        if self.ml_enabled:
            detections = self._apply_ml_detection(df, detections)
        
        return detections
    
    def _validate_and_clean_data(self, df: pd.DataFrame) -> pd.DataFrame:
        """Validate and clean the input data"""
        required_columns = ['time', 'user', 'ip', 'status']
        missing_columns = [col for col in required_columns if col not in df.columns]
        
        if missing_columns:
            raise ValueError(f"Missing required columns: {', '.join(missing_columns)}")
        
        # Convert time to datetime
        try:
            df['time'] = pd.to_datetime(df['time'])
        except Exception as e:
            raise ValueError(f"Invalid time format: {e}")
        
        # Clean and validate data
        df = df.dropna(subset=required_columns)
        df['status'] = df['status'].str.lower().str.strip()
        df['user'] = df['user'].str.strip()
        df['ip'] = df['ip'].str.strip()
        
        return df
    
    def _apply_rule_based_detection(self, df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Apply rule-based threat detection"""
        detections = []
        
        # Sort by time for proper analysis
        df = df.sort_values('time')
        
        # Track failed attempts by IP for brute force detection
        ip_failures = {}
        
        for idx, row in df.iterrows():
            detection = {
                'time': row['time'].strftime('%Y-%m-%d %H:%M:%S'),
                'user': row['user'],
                'ip': row['ip'],
                'status': row['status'],
                'rule_flags': [],
                'risk_score': 0
            }
            
            # Rule 1: Brute force detection
            if row['status'] == 'failed':
                ip = row['ip']
                current_time = row['time']
                
                # Initialize tracking for this IP
                if ip not in ip_failures:
                    ip_failures[ip] = []
                
                # Add current failure
                ip_failures[ip].append(current_time)
                
                # Remove failures outside the time window
                window_start = current_time - timedelta(minutes=self.config['brute_force_window_minutes'])
                ip_failures[ip] = [t for t in ip_failures[ip] if t >= window_start]
                
                # Check for brute force
                if len(ip_failures[ip]) >= self.config['brute_force_threshold']:
                    detection['rule_flags'].append('brute-force')
                    detection['risk_score'] += self.config['rule_weights']['brute_force']
            
            # Rule 2: Burst detection (high number of failures overall)
            failed_count = len([f for failures in ip_failures.values() for f in failures])
            if failed_count >= self.config['burst_threshold']:
                if 'brute-force' not in detection['rule_flags']:
                    detection['rule_flags'].append('burst')
                    detection['risk_score'] += self.config['rule_weights']['burst']
            
            # Rule 3: Unusual IP detection
            user_trusted_ips = self.trusted_ips.get(row['user'], [])
            if row['ip'] not in user_trusted_ips and row['user'] != 'unknown':
                detection['rule_flags'].append('unusual-ip')
                detection['risk_score'] += self.config['rule_weights']['unusual_ip']
            
            # Rule 4: Suspicious user names
            suspicious_users = ['unknown', '', 'test', 'admin', 'root']
            if row['user'].lower() in suspicious_users or len(row['user'].strip()) == 0:
                detection['rule_flags'].append('suspicious-user')
                detection['risk_score'] += self.config['rule_weights']['suspicious_user']
            
            # Clip risk score to 0-100 range
            detection['risk_score'] = min(100, max(0, detection['risk_score']))
            
            detections.append(detection)
        
        return detections
    
    def _apply_ml_detection(self, df: pd.DataFrame, detections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Apply ML-based anomaly detection"""
        try:
            # Extract features for ML model
            features = self._extract_ml_features(df)
            
            # Get anomaly scores
            anomaly_scores = self.ml_model.decision_function(features)
            
            # Normalize scores to 0-100 range
            min_score, max_score = anomaly_scores.min(), anomaly_scores.max()
            if max_score > min_score:
                normalized_scores = ((anomaly_scores - min_score) / (max_score - min_score)) * 100
            else:
                normalized_scores = np.zeros_like(anomaly_scores)
            
            # Combine with rule-based scores
            for i, detection in enumerate(detections):
                if i < len(normalized_scores):
                    rule_score = detection['risk_score']
                    ml_score = normalized_scores[i]
                    
                    # Combine scores: max(rule_score, ml_score * 0.6 + rule_score * 0.4)
                    combined_score = max(rule_score, ml_score * 0.6 + rule_score * 0.4)
                    detection['risk_score'] = min(100, max(0, int(combined_score)))
                    
                    # Add ML flag for high anomaly scores
                    if ml_score > 80:
                        if 'ml-anomaly' not in detection['rule_flags']:
                            detection['rule_flags'].append('ml-anomaly')
            
        except Exception as e:
            logger.warning(f"ML detection failed: {e}")
        
        return detections
    
    def _extract_ml_features(self, df: pd.DataFrame) -> np.ndarray:
        """Extract features for ML model"""
        features = []
        
        for idx, row in df.iterrows():
            # Hour of day feature
            hour_of_day = row['time'].hour
            
            # Failed attempts in last hour for this IP
            current_time = row['time']
            hour_ago = current_time - timedelta(hours=1)
            recent_failures = len(df[(df['ip'] == row['ip']) & 
                                   (df['time'] >= hour_ago) & 
                                   (df['time'] <= current_time) &
                                   (df['status'] == 'failed')])
            
            # Is known IP flag
            user_trusted_ips = self.trusted_ips.get(row['user'], [])
            known_ip_flag = 1 if row['ip'] in user_trusted_ips else 0
            
            # User failure ratio (failures / total attempts)
            user_total = len(df[df['user'] == row['user']])
            user_failures = len(df[(df['user'] == row['user']) & (df['status'] == 'failed')])
            user_fail_ratio = user_failures / user_total if user_total > 0 else 0
            
            features.append([hour_of_day, recent_failures, known_ip_flag, user_fail_ratio])
        
        return np.array(features)
