from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import pandas as pd
import os
import json
from werkzeug.utils import secure_filename
from werkzeug.exceptions import RequestEntityTooLarge
import logging
from datetime import datetime
import uuid

from detector import ThreatDetector

app = Flask(__name__)
CORS(app)

# Configuration
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size
app.config['UPLOAD_FOLDER'] = 'uploads'

# Ensure upload folder exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Initialize threat detector
detector = ThreatDetector()

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() == 'csv'

@app.errorhandler(400)
def bad_request(error):
    return jsonify({'error': 'Bad request', 'message': str(error)}), 400

@app.errorhandler(413)
def request_entity_too_large(error):
    return jsonify({'error': 'File too large', 'message': 'Maximum file size is 16MB'}), 413

@app.errorhandler(500)
def internal_server_error(error):
    logger.error(f"Internal server error: {str(error)}")
    return jsonify({'error': 'Internal server error', 'message': 'An unexpected error occurred'}), 500

@app.route('/api/detect', methods=['POST'])
def detect_threats():
    request_id = str(uuid.uuid4())[:8]
    logger.info(f"[{request_id}] Detection request received")
    
    try:
        # Handle file upload
        if 'file' in request.files:
            file = request.files['file']
            if file.filename == '':
                return jsonify({'error': 'No file selected'}), 400
            
            if not allowed_file(file.filename):
                return jsonify({'error': 'Invalid file type', 'message': 'Only CSV files are allowed'}), 400
            
            filename = secure_filename(file.filename)
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], f"{request_id}_{filename}")
            file.save(filepath)
            
            try:
                # Process CSV file
                detections = detector.detect_threats(filepath)
                
                # Clean up uploaded file
                os.remove(filepath)
                
                logger.info(f"[{request_id}] Processed CSV file: {len(detections)} detections")
                return jsonify(detections)
                
            except Exception as e:
                # Clean up file on error
                if os.path.exists(filepath):
                    os.remove(filepath)
                raise e
        
        # Handle JSON array input
        elif request.is_json:
            data = request.get_json()
            if not isinstance(data, list):
                return jsonify({'error': 'Invalid JSON format', 'message': 'Expected array of log objects'}), 400
            
            # Validate required fields
            required_fields = ['time', 'user', 'ip', 'status']
            for i, log_entry in enumerate(data):
                if not isinstance(log_entry, dict):
                    return jsonify({'error': f'Invalid log entry at index {i}', 'message': 'Each entry must be an object'}), 400
                
                missing_fields = [field for field in required_fields if field not in log_entry]
                if missing_fields:
                    return jsonify({
                        'error': f'Missing required fields in entry {i}', 
                        'message': f'Required fields: {", ".join(missing_fields)}'
                    }), 400
            
            # Convert to DataFrame and process
            df = pd.DataFrame(data)
            detections = detector.detect_threats(df)
            
            logger.info(f"[{request_id}] Processed JSON data: {len(detections)} detections")
            return jsonify(detections)
        
        else:
            return jsonify({'error': 'No data provided', 'message': 'Provide either a CSV file or JSON array'}), 400
    
    except pd.errors.EmptyDataError:
        return jsonify({'error': 'Empty file', 'message': 'The uploaded file is empty'}), 400
    except pd.errors.ParserError as e:
        return jsonify({'error': 'Invalid CSV format', 'message': str(e)}), 400
    except ValueError as e:
        return jsonify({'error': 'Data validation error', 'message': str(e)}), 400
    except Exception as e:
        logger.error(f"[{request_id}] Error processing request: {str(e)}")
        return jsonify({'error': 'Processing failed', 'message': 'Failed to process threat detection'}), 500

@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.utcnow().isoformat(),
        'ml_enabled': detector.ml_enabled
    })

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 8000))
    debug = os.environ.get('NODE_ENV') == 'development'
    app.run(host='0.0.0.0', port=port, debug=debug)
