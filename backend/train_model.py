import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
import os
from datetime import datetime, timedelta
import argparse

def extract_features(df):
    """Extract features for ML training"""
    features = []
    
    # Sort by time
    df = df.sort_values('time')
    
    # Trusted IPs mapping (same as in detector)
    trusted_ips = {
        'john.doe@company.com': ['192.168.1.50', '10.0.0.10'],
        'sarah.wilson@company.com': ['192.168.1.25', '10.0.0.25'], 
        'mike.johnson@company.com': ['192.168.1.50', '10.0.0.15'],
        'admin@company.com': ['192.168.1.1', '10.0.0.1']
    }
    
    for idx, row in df.iterrows():
        # Hour of day feature (0-23)
        hour_of_day = row['time'].hour
        
        # Failed attempts in last hour for this IP
        current_time = row['time']
        hour_ago = current_time - timedelta(hours=1)
        recent_failures = len(df[(df['ip'] == row['ip']) & 
                               (df['time'] >= hour_ago) & 
                               (df['time'] <= current_time) &
                               (df['status'] == 'failed')])
        
        # Is known IP flag (0 or 1)
        user_trusted_ips = trusted_ips.get(row['user'], [])
        known_ip_flag = 1 if row['ip'] in user_trusted_ips else 0
        
        # User failure ratio (0.0 to 1.0)
        user_total = len(df[df['user'] == row['user']])
        user_failures = len(df[(df['user'] == row['user']) & (df['status'] == 'failed')])
        user_fail_ratio = user_failures / user_total if user_total > 0 else 0
        
        features.append([hour_of_day, recent_failures, known_ip_flag, user_fail_ratio])
    
    return np.array(features)

def load_and_prepare_data(csv_path):
    """Load and prepare training data"""
    print(f"Loading data from {csv_path}...")
    
    # Load CSV
    df = pd.read_csv(csv_path)
    
    # Validate required columns
    required_columns = ['time', 'user', 'ip', 'status']
    missing_columns = [col for col in required_columns if col not in df.columns]
    
    if missing_columns:
        raise ValueError(f"Missing required columns: {', '.join(missing_columns)}")
    
    # Clean data
    df = df.dropna(subset=required_columns)
    df['time'] = pd.to_datetime(df['time'])
    df['status'] = df['status'].str.lower().str.strip()
    df['user'] = df['user'].str.strip()
    df['ip'] = df['ip'].str.strip()
    
    print(f"Loaded {len(df)} records")
    print(f"Date range: {df['time'].min()} to {df['time'].max()}")
    print(f"Unique users: {df['user'].nunique()}")
    print(f"Unique IPs: {df['ip'].nunique()}")
    print(f"Success rate: {(df['status'] == 'success').mean():.2%}")
    
    return df

def train_isolation_forest(features):
    """Train IsolationForest model"""
    print("Training IsolationForest model...")
    
    # Standardize features
    scaler = StandardScaler()
    features_scaled = scaler.fit_transform(features)
    
    # Train IsolationForest
    # contamination=0.1 assumes 10% of data points are anomalies
    model = IsolationForest(
        contamination=0.1,
        random_state=42,
        n_estimators=100
    )
    
    model.fit(features_scaled)
    
    # Get anomaly scores for evaluation
    anomaly_scores = model.decision_function(features_scaled)
    anomaly_predictions = model.predict(features_scaled)
    
    print(f"Training completed")
    print(f"Anomalies detected: {(anomaly_predictions == -1).sum()} / {len(anomaly_predictions)} ({(anomaly_predictions == -1).mean():.2%})")
    print(f"Anomaly score range: {anomaly_scores.min():.3f} to {anomaly_scores.max():.3f}")
    
    return model, scaler

def save_model(model, scaler, model_dir):
    """Save trained model and scaler"""
    os.makedirs(model_dir, exist_ok=True)
    
    model_path = os.path.join(model_dir, 'isolation_forest.pkl')
    scaler_path = os.path.join(model_dir, 'scaler.pkl')
    
    print(f"Saving model to {model_path}...")
    joblib.dump(model, model_path)
    
    print(f"Saving scaler to {scaler_path}...")
    joblib.dump(scaler, scaler_path)
    
    print("Model saved successfully!")

def main():
    parser = argparse.ArgumentParser(description='Train ML model for threat detection')
    parser.add_argument('--data', default='data/ai_threat_logins.csv', 
                       help='Path to training CSV file')
    parser.add_argument('--model-dir', default='backend/model',
                       help='Directory to save model')
    
    args = parser.parse_args()
    
    try:
        # Load and prepare data
        df = load_and_prepare_data(args.data)
        
        # Extract features
        print("Extracting features...")
        features = extract_features(df)
        print(f"Extracted {features.shape[1]} features from {features.shape[0]} samples")
        
        # Train model
        model, scaler = train_isolation_forest(features)
        
        # Save model
        save_model(model, scaler, args.model_dir)
        
        print("\nTraining completed successfully!")
        print("Model is ready for use in threat detection.")
        
    except Exception as e:
        print(f"Error during training: {e}")
        return 1
    
    return 0

if __name__ == '__main__':
    exit(main())
