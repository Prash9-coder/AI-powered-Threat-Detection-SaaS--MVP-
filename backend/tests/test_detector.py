import pytest
import pandas as pd
from datetime import datetime, timedelta
import tempfile
import os

from detector import ThreatDetector

class TestThreatDetector:
    
    def setup_method(self):
        """Set up test fixtures"""
        self.detector = ThreatDetector()
        
        # Create test data
        self.test_data = [
            {'time': '2025-01-27 10:00:00', 'user': 'john.doe@company.com', 'ip': '192.168.1.100', 'status': 'failed'},
            {'time': '2025-01-27 10:01:00', 'user': 'john.doe@company.com', 'ip': '192.168.1.100', 'status': 'failed'},
            {'time': '2025-01-27 10:02:00', 'user': 'john.doe@company.com', 'ip': '192.168.1.100', 'status': 'failed'},
            {'time': '2025-01-27 10:03:00', 'user': 'john.doe@company.com', 'ip': '192.168.1.100', 'status': 'failed'},
            {'time': '2025-01-27 10:04:00', 'user': 'john.doe@company.com', 'ip': '192.168.1.100', 'status': 'failed'},
            {'time': '2025-01-27 10:05:00', 'user': 'john.doe@company.com', 'ip': '192.168.1.100', 'status': 'failed'},
            {'time': '2025-01-27 10:06:00', 'user': 'john.doe@company.com', 'ip': '192.168.1.50', 'status': 'success'},
            {'time': '2025-01-27 10:07:00', 'user': 'unknown', 'ip': '203.0.113.15', 'status': 'failed'},
            {'time': '2025-01-27 10:08:00', 'user': 'sarah.wilson@company.com', 'ip': '10.0.0.99', 'status': 'success'},
        ]
    
    def test_brute_force_detection(self):
        """Test brute force attack detection"""
        df = pd.DataFrame(self.test_data)
        detections = self.detector.detect_threats(df)
        
        # Check that the 6th failed attempt from same IP triggers brute-force flag
        brute_force_detections = [d for d in detections if 'brute-force' in d['rule_flags']]
        assert len(brute_force_detections) > 0, "Should detect brute force attacks"
        
        # Check that brute force has high risk score
        brute_force_detection = brute_force_detections[0]
        assert brute_force_detection['risk_score'] >= 70, f"Brute force should have high risk score, got {brute_force_detection['risk_score']}"
    
    def test_unusual_ip_detection(self):
        """Test unusual IP detection"""
        df = pd.DataFrame(self.test_data)
        detections = self.detector.detect_threats(df)
        
        # Find detection for john.doe from untrusted IP
        unusual_ip_detections = [d for d in detections if d['user'] == 'john.doe@company.com' and d['ip'] == '192.168.1.100' and 'unusual-ip' in d['rule_flags']]
        assert len(unusual_ip_detections) > 0, "Should detect unusual IP for known user"
        
        # Check that trusted IP doesn't trigger unusual IP flag
        trusted_ip_detections = [d for d in detections if d['user'] == 'john.doe@company.com' and d['ip'] == '192.168.1.50']
        assert len(trusted_ip_detections) > 0, "Should have detection for trusted IP"
        assert 'unusual-ip' not in trusted_ip_detections[0]['rule_flags'], "Trusted IP should not be flagged as unusual"
    
    def test_suspicious_user_detection(self):
        """Test suspicious username detection"""
        df = pd.DataFrame(self.test_data)
        detections = self.detector.detect_threats(df)
        
        # Find detection for 'unknown' user
        suspicious_user_detections = [d for d in detections if d['user'] == 'unknown' and 'suspicious-user' in d['rule_flags']]
        assert len(suspicious_user_detections) > 0, "Should detect suspicious usernames"
        
        # Check risk score includes suspicious user weight
        suspicious_detection = suspicious_user_detections[0]
        assert suspicious_detection['risk_score'] >= 30, "Suspicious user should contribute to risk score"
    
    def test_risk_score_calculation(self):
        """Test risk score calculation and bounds"""
        df = pd.DataFrame(self.test_data)
        detections = self.detector.detect_threats(df)
        
        # Check all risk scores are within 0-100 range
        for detection in detections:
            assert 0 <= detection['risk_score'] <= 100, f"Risk score {detection['risk_score']} should be between 0-100"
        
        # Check that multiple flags increase risk score
        multi_flag_detections = [d for d in detections if len(d['rule_flags']) > 1]
        if multi_flag_detections:
            multi_flag_score = multi_flag_detections[0]['risk_score']
            single_flag_detections = [d for d in detections if len(d['rule_flags']) == 1]
            if single_flag_detections:
                single_flag_score = single_flag_detections[0]['risk_score']
                assert multi_flag_score > single_flag_score, "Multiple flags should result in higher risk score"
    
    def test_csv_file_input(self):
        """Test CSV file input processing"""
        # Create temporary CSV file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            df = pd.DataFrame(self.test_data)
            df.to_csv(f.name, index=False)
            temp_csv_path = f.name
        
        try:
            # Test file input
            detections = self.detector.detect_threats(temp_csv_path)
            assert len(detections) == len(self.test_data), "Should process all records from CSV file"
            
            # Verify data structure
            for detection in detections:
                required_keys = ['time', 'user', 'ip', 'status', 'rule_flags', 'risk_score']
                for key in required_keys:
                    assert key in detection, f"Detection should contain {key}"
        
        finally:
            # Clean up temporary file
            os.unlink(temp_csv_path)
    
    def test_dataframe_input(self):
        """Test DataFrame input processing"""
        df = pd.DataFrame(self.test_data)
        detections = self.detector.detect_threats(df)
        
        assert len(detections) == len(self.test_data), "Should process all records from DataFrame"
        
        # Verify data structure
        for detection in detections:
            required_keys = ['time', 'user', 'ip', 'status', 'rule_flags', 'risk_score']
            for key in required_keys:
                assert key in detection, f"Detection should contain {key}"
    
    def test_invalid_data_handling(self):
        """Test handling of invalid data"""
        # Test missing columns
        invalid_data = [{'time': '2025-01-27 10:00:00', 'user': 'test'}]  # Missing ip and status
        df_invalid = pd.DataFrame(invalid_data)
        
        with pytest.raises(ValueError, match="Missing required columns"):
            self.detector.detect_threats(df_invalid)
        
        # Test invalid time format
        invalid_time_data = [{'time': 'invalid-time', 'user': 'test', 'ip': '1.1.1.1', 'status': 'success'}]
        df_invalid_time = pd.DataFrame(invalid_time_data)
        
        with pytest.raises(ValueError, match="Invalid time format"):
            self.detector.detect_threats(df_invalid_time)
    
    def test_empty_data_handling(self):
        """Test handling of empty data"""
        empty_df = pd.DataFrame(columns=['time', 'user', 'ip', 'status'])
        detections = self.detector.detect_threats(empty_df)
        
        assert len(detections) == 0, "Empty data should return empty detections"
    
    def test_burst_detection(self):
        """Test burst detection (high overall failure rate)"""
        # Create data with many failures to trigger burst detection
        burst_data = []
        for i in range(15):  # More than burst_threshold
            burst_data.append({
                'time': f'2025-01-27 10:{i:02d}:00',
                'user': f'user{i}@company.com',
                'ip': f'192.168.1.{i}',
                'status': 'failed'
            })
        
        df = pd.DataFrame(burst_data)
        detections = self.detector.detect_threats(df)
        
        # Check that burst detection is triggered
        burst_detections = [d for d in detections if 'burst' in d['rule_flags']]
        assert len(burst_detections) > 0, "Should detect burst attacks"
