import re
import os
import pickle
from django.conf import settings
import logging
import datetime
from datetime import timezone

# SQL injection patterns - Pre-compiled regex patterns
SQL_INJECTION_PATTERNS = {
    'SQL_INJECTION': [
        re.compile(r'\b(?:select|insert|update|delete|drop|alter|create)\b', re.IGNORECASE),
        re.compile(r'\b(?:union|from|where|order\s+by|group\s+by)\b', re.IGNORECASE),
        re.compile(r'\b(?:exec|execute|sp_|xp_)\b', re.IGNORECASE),
        re.compile(r'\b(?:declare|set|select)\s+\w+\s*=\s*\w+\b', re.IGNORECASE),
        re.compile(r'\b(?:select\s+\*\s+from)\b', re.IGNORECASE),
        re.compile(r'\b(?:and\s+1=1|or\s+1=1)\b', re.IGNORECASE),
        re.compile(r'\b(?:\'\s*or\s*\'\b|"\s*or\s*"\b|\'\s*and\s*\'\b|"\s*and\s*"\b)', re.IGNORECASE)
    ],
    'WEB': [
        re.compile(r'\bunion\s+select\b', re.IGNORECASE),
        re.compile(r'\bfrom\s+\w+\s+where\s+\w+\s*=\s*\b', re.IGNORECASE),
        re.compile(r'\bfrom\s+\w+\s+where\s+\w+\s*=\s*"\b', re.IGNORECASE),
        re.compile(r'\bfrom\s+\w+\s+where\s+\w+\s*=\s*\'\s+or\s+\'\b', re.IGNORECASE),
        re.compile(r'\bfrom\s+\w+\s+where\s+\w+\s*=\s*"\s+or\s+"\'\b', re.IGNORECASE),
        re.compile(r'\bdrop\s+table\b', re.IGNORECASE),
        re.compile(r'\btruncate\s+table\b', re.IGNORECASE),
        re.compile(r'\bdelete\s+from\b', re.IGNORECASE),
        re.compile(r'\bexec\s+\w+\b', re.IGNORECASE),
        re.compile(r'\bexec\s+\(\b', re.IGNORECASE)
    ],
    'ADVANCED': [
        re.compile(r'\bsleep\b', re.IGNORECASE),
        re.compile(r'\bbenchmark\b', re.IGNORECASE),
        re.compile(r'\bpg_sleep\b', re.IGNORECASE),
        re.compile(r'\bload_file\b', re.IGNORECASE),
        re.compile(r'\binto\s+outfile\b', re.IGNORECASE),
        re.compile(r'\binto\s+dumpfile\b', re.IGNORECASE),
        re.compile(r'\bgrant\s+all\b', re.IGNORECASE),
        re.compile(r'\bgrant\s+all\s+privileges\b', re.IGNORECASE),
        re.compile(r'\bload\s+data\s+infile\b', re.IGNORECASE),
        re.compile(r'\bload\s+data\s+local\s+infile\b', re.IGNORECASE),
        re.compile(r'\bselect\s+\*\b', re.IGNORECASE),
        re.compile(r'\bselect\s+\*\s+from\b', re.IGNORECASE),
        re.compile(r'\bselect\s+\*\s+from\s+\w+\b', re.IGNORECASE),
        re.compile(r'\bselect\s+\*\s+from\s+\w+\s+where\b', re.IGNORECASE),
        re.compile(r'\bselect\s+\*\s+from\s+\w+\s+where\s+\w+\s*=\s*\b', re.IGNORECASE),
        re.compile(r'\bselect\s+\*\s+from\s+\w+\s+where\s+\w+\s*=\s*"\b', re.IGNORECASE)
    ]
}

# Define log type patterns for categorizing log entries
LOG_TYPE_PATTERNS = {
    'SQL': [
        re.compile(r'\b(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER)\b', re.IGNORECASE),
        re.compile(r'\b(?:FROM|WHERE|ORDER\s+BY|GROUP\s+BY|UNION)\b', re.IGNORECASE)
    ],
    'ERROR': [
        re.compile(r'\b(?:ERROR|EXCEPTION|FAIL(?:ED)?)\b', re.IGNORECASE),
        re.compile(r'\b(?:STACKTRACE|TRACEBACK)\b', re.IGNORECASE)
    ],
    'INFO': [
        re.compile(r'\b(?:INFO|DEBUG|TRACE)\b', re.IGNORECASE)
    ],
    'web': [
        re.compile(r'\bunion\s+select\b', re.IGNORECASE),
        re.compile(r'\bfrom\s+\w+\s+where\s+\w+\s*=\s*\b', re.IGNORECASE),
        re.compile(r'\bfrom\s+\w+\s+where\s+\w+\s*=\s*"\b', re.IGNORECASE),
        re.compile(r'\bfrom\s+\w+\s+where\s+\w+\s*=\s*\'\s+or\s+\'\b', re.IGNORECASE),
        re.compile(r'\bfrom\s+\w+\s+where\s+\w+\s*=\s*"\s+or\s+"\'\b', re.IGNORECASE),
        re.compile(r'\bdrop\s+table\b', re.IGNORECASE),
        re.compile(r'\btruncate\s+table\b', re.IGNORECASE),
        re.compile(r'\bdelete\s+from\b', re.IGNORECASE),
        re.compile(r'\bexec\s+\w+\b', re.IGNORECASE),
        re.compile(r'\bexec\s+\(\b', re.IGNORECASE)
    ],
    'advanced': [
        re.compile(r'\bsleep\b', re.IGNORECASE),
        re.compile(r'\bbenchmark\b', re.IGNORECASE),
        re.compile(r'\bpg_sleep\b', re.IGNORECASE),
        re.compile(r'\bload_file\b', re.IGNORECASE),
        re.compile(r'\binto\s+outfile\b', re.IGNORECASE),
        re.compile(r'\binto\s+dumpfile\b', re.IGNORECASE),
        re.compile(r'\bgrant\s+all\b', re.IGNORECASE),
        re.compile(r'\bgrant\s+all\s+privileges\b', re.IGNORECASE),
        re.compile(r'\bload\s+data\s+infile\b', re.IGNORECASE),
        re.compile(r'\bload\s+data\s+local\s+infile\b', re.IGNORECASE),
        re.compile(r'\bselect\s+\*\b', re.IGNORECASE),
        re.compile(r'\bselect\s+\*\s+from\b', re.IGNORECASE),
        re.compile(r'\bselect\s+\*\s+from\s+\w+\b', re.IGNORECASE),
        re.compile(r'\bselect\s+\*\s+from\s+\w+\s+where\b', re.IGNORECASE),
        re.compile(r'\bselect\s+\*\s+from\s+\w+\s+where\s+\w+\s*=\s*\b', re.IGNORECASE),
        re.compile(r'\bselect\s+\*\s+from\s+\w+\s+where\s+\w+\s*=\s*"\b', re.IGNORECASE)
    ],
    'generic': [
        re.compile(r'.*', re.IGNORECASE)  # Match any line
    ]
}

class SQLInjectionDetector:
    def __init__(self):
        # Initialize patterns with compiled regex
        self.patterns = {
            'SQL_INJECTION': [
                re.compile(pattern, re.IGNORECASE) for pattern in [
                    r'\b(?:select|insert|update|delete|drop|alter|create)\b',
                    r'\b(?:union|from|where|order\s+by|group\s+by)\b',
                    r'\b(?:exec|execute|sp_|xp_)\b',
                    r'\b(?:declare|set|select)\s+\w+\s*=\s*\w+\b',
                    r'\b(?:select\s+\*\s+from)\b',
                    r'\b(?:and\s+1=1|or\s+1=1)\b',
                    r'\b(?:\'\s*or\s*\'\b|"\s*or\s*"\b|\'\s*and\s*\'\b|"\s*and\s*"\b)'
                ]
            ],
            'WEB': [
                re.compile(pattern, re.IGNORECASE) for pattern in [
                    r'\bunion\s+select\b',
                    r'\bfrom\s+\w+\s+where\s+\w+\s*=\s*\b',
                    r'\bfrom\s+\w+\s+where\s+\w+\s*=\s*"\b',
                    r'\bfrom\s+\w+\s+where\s+\w+\s*=\s*\'\s+or\s+\'\b',
                    r'\bfrom\s+\w+\s+where\s+\w+\s*=\s*"\s+or\s+"\'\b',
                    r'\bdrop\s+table\b',
                    r'\btruncate\s+table\b',
                    r'\bdelete\s+from\b',
                    r'\bexec\s+\w+\b',
                    r'\bexec\s+\(\b'
                ]
            ],
            'ADVANCED': [
                re.compile(pattern, re.IGNORECASE) for pattern in [
                    r'\bsleep\b',
                    r'\bbenchmark\b',
                    r'\bpg_sleep\b',
                    r'\bload_file\b',
                    r'\binto\s+outfile\b',
                    r'\binto\s+dumpfile\b',
                    r'\bgrant\s+all\b',
                    r'\bgrant\s+all\s+privileges\b',
                    r'\bload\s+data\s+infile\b',
                    r'\bload\s+data\s+local\s+infile\b',
                    r'\bselect\s+\*\b',
                    r'\bselect\s+\*\s+from\b',
                    r'\bselect\s+\*\s+from\s+\w+\b',
                    r'\bselect\s+\*\s+from\s+\w+\s+where\b',
                    r'\bselect\s+\*\s+from\s+\w+\s+where\s+\w+\s*=\s*\b',
                    r'\bselect\s+\*\s+from\s+\w+\s+where\s+\w+\s*=\s*"\b'
                ]
            ]
        }
        
        # Initialize ML components
        self.vectorizer = None
        self.scaler = None
        self.model = None
        self.ml_threshold = 0.7  # Confidence threshold for ML prediction
        self.ml_enabled = False
        
        # Try to load ML components
        if self._load_model():
            self.ml_enabled = True
            logging.info("ML detection enabled")
        else:
            logging.info("ML detection disabled - using regex only")
        
        logging.info("SQL Injection Detector initialized with %d patterns", 
                    sum(len(p) for p in self.patterns.values()))

    def _load_model(self):
        """Load the trained ML model and vectorizer"""
        try:
            model_dir = os.path.join(settings.BASE_DIR, 'sql_detection', 'models')
            if not os.path.exists(model_dir):
                logging.warning("Model directory not found")
                return None
            
            # Initialize empty vectorizer and model
            self.vectorizer = None
            self.model = None
            
            # Try to load vectorizer
            vectorizer_path = os.path.join(model_dir, 'vectorizer.pkl')
            if os.path.exists(vectorizer_path):
                try:
                    with open(vectorizer_path, 'rb') as f:
                        self.vectorizer = pickle.load(f)
                    logging.info("Vectorizer loaded successfully")
                except Exception as e:
                    logging.warning(f"Error loading vectorizer: {str(e)}")
            
            # Try to load scaler
            scaler_path = os.path.join(model_dir, 'scaler.pkl')
            if os.path.exists(scaler_path):
                try:
                    with open(scaler_path, 'rb') as f:
                        self.scaler = pickle.load(f)
                    logging.info("Scaler loaded successfully")
                except Exception as e:
                    logging.warning(f"Error loading scaler: {str(e)}")

            # Try to load model
            model_path = os.path.join(model_dir, 'model.pkl')
            if os.path.exists(model_path):
                try:
                    with open(model_path, 'rb') as f:
                        self.model = pickle.load(f)
                    logging.info("Model loaded successfully")
                except Exception as e:
                    logging.warning(f"Error loading model: {str(e)}")
            
            if self.vectorizer and self.model:
                logging.info("Both model and vectorizer loaded successfully")
                return True
            elif self.vectorizer:
                logging.info("Only vectorizer loaded successfully")
                return True
            elif self.model:
                logging.info("Only model loaded successfully")
                return True
            else:
                logging.warning("Neither model nor vectorizer loaded")
                return False
        except Exception as e:
            logging.error(f"Error loading ML components: {str(e)}")
            return False

    def _get_ml_prediction(self, query):
        """Get ML prediction for a query"""
        if not self.model or not self.vectorizer:
            return {
                'is_suspicious': False,
                'regex_score': 0,
                'ml_score': 0.0,
                'total_score': 0,
                'severity': 'LOW',
                'detection_methods': ['ML'],
                'matched_patterns': [],
                'ml_features': [],
                'regex_only': False,
                'ml_only': False,
                'both': False
            }

        try:
            # Transform query using vectorizer
            feature_array = self.vectorizer.transform([query])

            # Scale features if scaler is available
            if self.scaler:
                feature_array = self.scaler.transform(feature_array)

            # Get prediction probability
            prob = self.model.predict_proba(feature_array)[0][1]
            
            # Get important features
            feature_names = self.vectorizer.get_feature_names_out()
            feature_importance = self.model.feature_importances_
            
            # Get top 5 important features
            top_features = []
            for idx in (-feature_importance).argsort()[:5]:
                top_features.append(feature_names[idx])
            
            # Calculate severity based on probability
            if prob >= 0.9:
                severity = 'HIGH'
            elif prob >= 0.6:
                severity = 'MEDIUM'
            else:
                severity = 'LOW'
            
            return {
                'is_suspicious': prob >= self.ml_threshold,
                'regex_score': 0,
                'ml_score': prob,
                'total_score': prob * 10,
                'severity': severity,
                'detection_methods': ['ML'],
                'matched_patterns': [],
                'ml_features': top_features,
                'regex_only': False,
                'ml_only': True,
                'both': False
            }
        except Exception as e:
            logging.error(f"Error in ML prediction: {str(e)}")
            return {
                'is_suspicious': False,
                'regex_score': 0,
                'ml_score': 0.0,
                'total_score': 0,
                'severity': 'LOW',
                'detection_methods': ['ML'],
                'matched_patterns': [],
                'ml_features': [],
                'regex_only': False,
                'ml_only': False,
                'both': False
            }

    def analyze_log_file(self, file_path):
        """
        Analyze a log file for SQL injection patterns.
        Returns a dictionary with overall statistics and individual query results.
        """
        try:
            # Initialize results
            results = []
            suspicious_count = 0
            total_entries = 0
            detected_log_type = None
            
            # Try to detect log type
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    first_lines = f.readlines()[:5]
            except UnicodeDecodeError:
                with open(file_path, 'r', encoding='latin1') as f:
                    first_lines = f.readlines()[:5]
            
            # Detect log type from first lines
            for line in first_lines:
                line = line.strip()
                if not line:
                    continue
                
                # Try each pattern category
                for log_type, patterns in LOG_TYPE_PATTERNS.items():
                    if isinstance(patterns, list):
                        for pattern in patterns:
                            if pattern.match(line):
                                detected_log_type = log_type
                                break
                    else:
                        if patterns.match(line):
                            detected_log_type = log_type
                            break
                    
                    if detected_log_type:
                        break
                
                if detected_log_type:
                    break
            
            if not detected_log_type:
                # Try to detect based on content
                for line in first_lines:
                    if 'sql' in line.lower() or 'query' in line.lower():
                        detected_log_type = 'SQL'
                        break
                    elif 'error' in line.lower():
                        detected_log_type = 'ERROR'
                        break
                    elif 'info' in line.lower():
                        detected_log_type = 'INFO'
                        break
                    elif any(pattern.match(line) for pattern in self.patterns['WEB']):
                        detected_log_type = 'web'
                        break
                    elif any(pattern.match(line) for pattern in self.patterns['ADVANCED']):
                        detected_log_type = 'advanced'
                        break
            
            if not detected_log_type:
                detected_log_type = 'generic'
                logging.info("No specific log type detected, defaulting to generic")
            
            # Process all lines
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    lines = f.readlines()
            except UnicodeDecodeError:
                with open(file_path, 'r', encoding='latin1') as f:
                    lines = f.readlines()
            
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                total_entries += 1
                
                # Process line based on log type
                if detected_log_type == 'generic':
                    query = line
                    result = self.detect_sql_injection(query)
                    formatted_analysis = {
                        'timestamp': datetime.datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),
                        'query': query,
                        'result': result
                    }
                else:
                    patterns = LOG_TYPE_PATTERNS[detected_log_type]
                    if isinstance(patterns, list):
                        for pattern in patterns:
                            if pattern.match(line):
                                query = line
                                result = self.detect_sql_injection(query)
                                formatted_analysis = {
                                    'timestamp': datetime.datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),
                                    'query': query,
                                    'result': result
                                }
                                break
                    else:
                        if patterns.match(line):
                            query = line
                            result = self.detect_sql_injection(query)
                            formatted_analysis = {
                                'timestamp': datetime.datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),
                                'query': query,
                                'result': result
                            }
                
                if not formatted_analysis:
                    continue
                
                results.append(formatted_analysis)
                if result['is_suspicious']:
                    suspicious_count += 1

            # Calculate overall statistics
            return {
                'total_entries': total_entries,
                'suspicious_entries': suspicious_count,
                'suspicious_ratio': suspicious_count / total_entries if total_entries > 0 else 0,
                'results': results,
                'log_type': detected_log_type,
                'patterns_used': sum(len(p) for p in self.patterns.values())
            }
            
        except Exception as e:
            logging.error(f"Error analyzing log file: {str(e)}", exc_info=True)
            return {
                'total_queries': 0,
                'suspicious_count': 0,
                'suspicious_ratio': 0,
                'results': []
            }

    def detect_sql_injection(self, query):
        """Detect SQL injection in a single query."""
        try:
            # Initialize result dictionary
            result = {
                'is_suspicious': False,
                'regex_score': 0,
                'ml_score': 0.0,
                'total_score': 0,
                'severity': 'LOW',
                'detection_methods': [],
                'matched_patterns': [],
                'suspicious_patterns': [],
                'regex_only': False,
                'ml_only': False,
                'both': False
            }
            
            # Clean and normalize query
            query = query.strip().lower()  # Convert to lowercase for better matching
            if not query:
                return result
                
            # Apply regex patterns
            regex_score = 0
            matched_patterns = []
            suspicious_patterns = []
            
            # Check each pattern category
            for category, patterns in self.patterns.items():
                if not isinstance(patterns, list):
                    patterns = [patterns]
                
                for pattern in patterns:
                    try:
                        # Try both search and match methods
                        if hasattr(pattern, 'search') and (pattern.search(query) or pattern.match(query)):
                            regex_score += 1
                            matched_patterns.append(pattern.pattern)
                            
                            # Adjust severity based on pattern category
                            if category == 'SQL_INJECTION':
                                result['severity'] = 'HIGH'
                                suspicious_patterns.append(pattern.pattern)
                            elif category == 'ADVANCED':
                                result['severity'] = 'MEDIUM'
                                suspicious_patterns.append(pattern.pattern)
                            else:
                                result['severity'] = 'MEDIUM'
                                suspicious_patterns.append(pattern.pattern)
                    except Exception as e:
                        logging.error(f"Error matching pattern {pattern}: {str(e)}")
                        continue
            
            # Normalize regex score (0-100)
            max_patterns = sum(len(p) for p in self.patterns.values())
            if max_patterns > 0:
                result['regex_score'] = min(100, (regex_score / max_patterns) * 100)
            else:
                result['regex_score'] = 0
            
            # Update detection methods
            if result['regex_score'] > 0:
                result['detection_methods'].append('Regex Pattern Matching')
                result['regex_only'] = True
            
            # Calculate total score (0-100)
            result['total_score'] = int(result['regex_score'])
            
            # Update suspicious status based on scores
            if result['total_score'] >= 40:  # Lowered threshold
                result['is_suspicious'] = True
                result['severity'] = 'HIGH' if len(suspicious_patterns) > 1 else 'MEDIUM'
            elif result['total_score'] >= 20:  # Lowered threshold
                result['is_suspicious'] = True
                result['severity'] = 'MEDIUM'
            elif result['total_score'] > 0:
                result['is_suspicious'] = True
                result['severity'] = 'LOW'
            
            # Store matched patterns
            result['matched_patterns'] = list(set(matched_patterns))  # Remove duplicates
            result['suspicious_patterns'] = list(set(suspicious_patterns))  # Remove duplicates
            
            # Add ML prediction if available
            if self.ml_enabled and self.vectorizer and self.model:
                try:
                    # Transform query using vectorizer
                    feature_array = self.vectorizer.transform([query])
                    prob = self.model.predict_proba(feature_array)[0][1]
                    result['ml_score'] = prob
                    result['total_score'] = int((result['regex_score'] + prob * 100) / 2)
                    
                    # Update detection methods
                    result['detection_methods'].append('ML Prediction')
                    result['ml_only'] = True
                    result['both'] = True
                    
                    # Update suspicious status based on ML
                    if prob >= self.ml_threshold:
                        result['is_suspicious'] = True
                        if result['severity'] == 'LOW':
                            result['severity'] = 'MEDIUM'
                except Exception as e:
                    logging.error(f"Error in ML prediction: {str(e)}")

            # Log the detection result
            logging.debug(f"Detection result for query '{query[:100]}': {result}")
            
            # Return the result
            return result
            
        except Exception as e:
            logging.error(f"Error detecting SQL injection: {str(e)}", exc_info=True)
            error_result = {
                'is_suspicious': False,
                'regex_score': 0,
                'ml_score': 0.0,
                'total_score': 0,
                'severity': 'LOW',
                'detection_methods': [],
                'matched_patterns': [],
                'suspicious_patterns': [],
                'regex_only': False,
                'ml_only': False,
                'both': False
            }
            logging.error(f"Returning error result: {error_result}")
            return error_result
            
            # Update matched patterns
            result['matched_patterns'] = matched_patterns
            
            return result
            
        except Exception as e:
            logging.error(f"Error in SQL injection detection: {str(e)}", exc_info=True)
            return {
                'is_suspicious': False,
                'regex_score': 0,
                'ml_score': 0.0,
                'total_score': 0,
                'severity': 'LOW',
                'detection_methods': ['Regex Pattern Matching'],
                'matched_patterns': [],
                'ml_features': [],
                'regex_only': True,
                'ml_only': False,
                'both': False
            }

    def analyze_web_log(self, log_line):
        """Analyze a single web log line for SQL injection attempts."""
        try:
            suspicious_count = 0
            results = []
            query_params = {}
            
            # Try different log patterns
            for log_type, pattern in LOG_TYPE_PATTERNS.items():
                match = pattern.match(log_line)
                if match:
                    data = match.groupdict()
                    logging.debug(f"Analyzing log entry: {log_line[:100]}...")
                    logging.debug(f"Extracted data: {data}")
                    
                    # For MySQL slow query logs, analyze specific patterns
                    if log_type == 'mysql':
                        query = data.get('query', '')
                        if query:
                            # Check for time-based attacks
                            if any(pattern in query.lower() for pattern in ['sleep', 'benchmark', 'pg_sleep']):
                                logging.warning(f"Time-based attack detected: {query[:50]}...")
                                suspicious_count += 1
                                results.append({
                                    'type': 'time_based',
                                    'value': query,
                                    'result': {'is_suspicious': True, 'severity': 'High', 'detection_methods': ['Time-based Attack']}
                                })
                            
                            # Check for data manipulation
                            if any(pattern in query.lower() for pattern in ['delete', 'update', 'insert']):
                                logging.info(f"Data manipulation detected: {query[:50]}...")
                                suspicious_count += 1
                                results.append({
                                    'type': 'data_manipulation',
                                    'value': query,
                                    'result': {'is_suspicious': True, 'severity': 'Medium', 'detection_methods': ['Data Manipulation']}
                                })
                            
                            # Check for information gathering
                            if any(pattern in query.lower() for pattern in ['version', 'user', 'database', 'show tables', 'show columns']):
                                logging.info(f"Information gathering detected: {query[:50]}...")
                                suspicious_count += 1
                                results.append({
                                    'type': 'info_gathering',
                                    'value': query,
                                    'result': {'is_suspicious': True, 'severity': 'Medium', 'detection_methods': ['Information Gathering']}
                                })
                            
                            # Check for full table scans
                            if 'select *' in query.lower() and 'from' in query.lower():
                                logging.info(f"Full table scan detected: {query[:50]}...")
                                suspicious_count += 1
                                results.append({
                                    'type': 'full_scan',
                                    'value': query,
                                    'result': {'is_suspicious': True, 'severity': 'Low', 'detection_methods': ['Full Table Scan']}
                                })
                            
                            # Check for union-based injection
                            if 'union' in query.lower() and 'select' in query.lower():
                                logging.warning(f"Union-based injection detected: {query[:50]}...")
                                suspicious_count += 1
                                results.append({
                                    'type': 'union_injection',
                                    'value': query,
                                    'result': {'is_suspicious': True, 'severity': 'High', 'detection_methods': ['Union-based Injection']}
                                })
                            
                            # Check for file operations
                            if any(pattern in query.lower() for pattern in ['load_file', 'into outfile', 'into dumpfile']):
                                logging.warning(f"File operation detected: {query[:50]}...")
                                suspicious_count += 1
                                results.append({
                                    'type': 'file_operation',
                                    'value': query,
                                    'result': {'is_suspicious': True, 'severity': 'High', 'detection_methods': ['File Operation']}
                                })
                            
                            # Check for privilege escalation
                            if any(pattern in query.lower() for pattern in ['grant', 'drop user', 'create user']):
                                logging.warning(f"Privilege escalation detected: {query[:50]}...")
                                suspicious_count += 1
                                results.append({
                                    'type': 'privilege_escalation',
                                    'value': query,
                                    'result': {'is_suspicious': True, 'severity': 'High', 'detection_methods': ['Privilege Escalation']}
                                })
                    
                    # For Apache logs, analyze URL and query parameters
                    if log_type == 'apache':
                    
                        url = data.get('url', '')
                        status = data.get('status', '')
                        if url:
                            # Check for SQL injection patterns in URL
                            result = self.detect_sql_injection(url)
                            if result['is_suspicious']:
                                suspicious_count += 1
                            results.append({
                                'type': 'url',
                                'value': url,
                                'result': result,
                                'status': status
                            })
                            
                            # Analyze query parameters if present
                            if '?' in url:
                                path, query_string = url.split('?', 1)
                                for param in query_string.split('&'):
                                    if '=' in param:
                                        key, value = param.split('=', 1)
                                        query_params[key] = value
                                        
                                        # Analyze each query parameter
                                        result = self.detect_sql_injection(value)
                                        if result['is_suspicious']:
                                            suspicious_count += 1
                                        results.append({
                                            'parameter': key,
                                            'value': value,
                                            'result': result,
                                            'status': status
                                        })
                    
                    # For database logs, analyze the full query
                    if log_type in ['mysql', 'postgres']:
                        query = data.get('query', '')
                        if query:
                            logging.debug(f"Analyzing database query: {query[:100]}...")
                            result = self.detect_sql_injection(query)
                            logging.debug(f"Query detection result: {result}")
                            if result['is_suspicious']:
                                suspicious_count += 1
                            results.append({
                                'query': query,
                                'result': result
                            })
                    
                    return {
                        'log_type': log_type,
                        'timestamp': data.get('timestamp', ''),
                        'ip': data.get('ip', ''),
                        'method': data.get('method', ''),
                        'url': data.get('url', ''),
                        'status': data.get('status', ''),
                        'command': data.get('command', ''),
                        'query': data.get('query', ''),
                        'query_params': query_params,
                        'suspicious_count': suspicious_count,
                        'total_params': len(query_params),
                        'results': results,
                        'detection_methods': []
                    }
            
            return None
        except Exception as e:
            logging.error(f"Error analyzing web log: {str(e)}\nLog line: {log_line}")
            return None
            
            return None
            logging.error(f"Error analyzing web log: {str(e)}")
            return None

    def analyze_log_file(self, file_path):
        """Analyze a log file for SQL injection patterns."""
        try:
            # Read the file with encoding fallback
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    lines = f.readlines()
            except UnicodeDecodeError:
                with open(file_path, 'r', encoding='latin1') as f:
                    lines = f.readlines()
            except Exception as e:
                logging.error(f"Error reading file: {str(e)}", exc_info=True)
                return {
                    'error': 'File reading error',
                    'details': str(e)
                }

            if not lines:
                return {
                    'error': 'Empty file',
                    'details': 'The uploaded file appears to be empty'
                }

            total_entries = 0
            suspicious_entries = 0
            results = []
            detected_log_type = None

            # Try to detect log type
            for line in lines[:5]:  # Check first 5 lines
                line = line.strip()
                if not line:
                    continue

                # Try each pattern category
                for log_type, patterns in LOG_TYPE_PATTERNS.items():
                    if isinstance(patterns, list):
                        for pattern in patterns:
                            if pattern.match(line):
                                detected_log_type = log_type
                                break
                    else:
                        if patterns.match(line):
                            detected_log_type = log_type
                            break

                    if detected_log_type:
                        break

                if detected_log_type:
                    break

            if not detected_log_type:
                # Try to detect based on content
                for line in lines[:5]:
                    if 'sql' in line.lower() or 'query' in line.lower():
                        detected_log_type = 'SQL'
                        break
                    elif 'error' in line.lower():
                        detected_log_type = 'ERROR'
                        break
                    elif 'info' in line.lower():
                        detected_log_type = 'INFO'
                        break
                    elif any(pattern.match(line) for pattern in self.patterns['WEB']):
                        detected_log_type = 'web'
                        break
                    elif any(pattern.match(line) for pattern in self.patterns['ADVANCED']):
                        detected_log_type = 'advanced'
                        break

            if not detected_log_type:
                detected_log_type = 'generic'
                logging.info("No specific log type detected, defaulting to generic")

            # Process all lines
            for line in lines:
                line = line.strip()
                if not line:
                    continue

                total_entries += 1

                # For generic type, just use the line as is
                if detected_log_type == 'generic':
                    query = line
                    result = self.detect_sql_injection(query)
                    formatted_analysis = {
                        'timestamp': datetime.datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),
                        'query': query,
                        'result': result
                    }
                else:
                    # Get the pattern for this log type
                    patterns = LOG_TYPE_PATTERNS[detected_log_type]
                    if isinstance(patterns, list):
                        for pattern in patterns:
                            if pattern.match(line):
                                query = line
                                result = self.detect_sql_injection(query)
                                formatted_analysis = {
                                    'timestamp': datetime.datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),
                                    'query': query,
                                    'result': result
                                }
                                break
                    else:
                        if patterns.match(line):
                            query = line
                        else:
                            match = pattern.match(line)

                        if not match:
                            continue

                        try:
                            data = match.groupdict()
                            query = data.get('query') or line
                            result = self.detect_sql_injection(query)

                            formatted_analysis = {
                                'timestamp': data.get('timestamp', timezone.now().strftime('%Y-%m-%d %H:%M:%S')),
                                'query': query,
                                'result': result
                            }

                            # Add log-specific fields
                            if detected_log_type == 'apache':
                                formatted_analysis.update({
                                    'ip_address': data.get('ip'),
                                    'request_method': data.get('method'),
                                    'request_path': data.get('path'),
                                    'response_code': data.get('code')
                                })
                            elif detected_log_type == 'mysql':
                                formatted_analysis.update({
                                    'user': data.get('user'),
                                    'database': data.get('database'),
                                    'thread_id': data.get('thread_id')
                                })
                            elif detected_log_type == 'postgresql':
                                formatted_analysis.update({
                                    'user': data.get('user'),
                                    'database': data.get('database'),
                                    'process_id': data.get('process_id')
                                })
                            elif detected_log_type == 'iis':
                                formatted_analysis.update({
                                    'ip': data.get('ip'),
                                    'method': data.get('method'),
                                    'url': data.get('url'),
                                    'status': data.get('status')
                                })

                            # Save to database
                            try:
                                log_entry = SQLInjectionLog.objects.create(
                                    query=query,
                                    log_type=detected_log_type,
                                    regex_score=result['regex_score'],
                                    ml_score=result['ml_score'],
                                    total_score=result['total_score'],
                                    severity=result['severity'],
                                    is_suspicious=result['is_suspicious']
                                )
                                logging.debug(f"Created log entry: {log_entry.id}")
                                
                                if result['is_suspicious'] and result['total_score'] >= 70:
                                    self.update_model_with_entry(
                                        query=query,
                                        regex_score=result['regex_score'],
                                        ml_score=result['ml_score'],
                                        total_score=result['total_score'],
                                        suspicious_patterns=result['matched_patterns'],
                                        detection_methods=result['detection_methods']
                                    )
                            except Exception as e:
                                logging.error(f"Error saving log entry: {str(e)}")

                        except Exception as e:
                            logging.error(f"Error processing log line: {str(e)}")
                            continue

                    # Add to results if suspicious
                    if result['is_suspicious']:
                        results.append(formatted_analysis)
                        suspicious_entries += 1

                # Convert boolean values to strings in the results
                def convert_bools(obj):
                    if isinstance(obj, dict):
                        return {k: convert_bools(v) for k, v in obj.items()}
                    if isinstance(obj, list):
                        return [convert_bools(item) for item in obj]
                    if isinstance(obj, bool):
                        return str(obj).lower()
                    return obj

                # Format the results exactly as the template expects
                if not results:
                    error_response = {
                        'error': 'No valid log entries found',
                        'details': 'The file may not be in a supported format'
                    }
                    return convert_bools(error_response)

                # Convert all boolean values in the analysis results first
                converted_results = []
                for result in results:
                    # Convert each field individually
                    converted_result = {
                        'ip': str(result.get('ip', '')),
                        'method': str(result.get('method', '')),
                        'url': str(result.get('url', '')),
                        'status': str(result.get('status', '')),
                        'thread_id': str(result.get('thread_id', '')),
                        'command': str(result.get('command', '')),
                        'query': str(result.get('query', '')),
                        'timestamp': str(result.get('timestamp', '')),
                        'result': {
                            'is_suspicious': str(result.get('result', {}).get('is_suspicious', False)).lower(),
                            'regex_score': float(result.get('result', {}).get('regex_score', 0.0)),
                            'ml_score': float(result.get('result', {}).get('ml_score', 0.0)),
                            'total_score': float(result.get('result', {}).get('total_score', 0.0)),
                            'severity': str(result.get('result', {}).get('severity', 'low'))
                        }
                    }
                    converted_results.append(converted_result)

                # Create the final response with all values converted
                final_response = {
                    'summary': {
                        'log_type': detected_log_type.upper(),
                        'total_entries': int(total_entries),
                        'suspicious_entries': int(suspicious_entries),
                        'detection_rate': f"{int((suspicious_entries/total_entries)*100)}%" if total_entries > 0 else "0%",
                        'timestamp': timezone.now().strftime('%Y-%m-%d %H:%M:%S')
                    },
                    'results': converted_results
                }

                return convert_bools(final_response)

        except Exception as e:
            logging.error(f"Error processing log file: {str(e)}", exc_info=True)
            return {
                'error': 'Processing error',
                'details': str(e)
            }

    def _extract_features(self, query):
        # Character frequency
        char_freq = len([c for c in query if c in string.punctuation]) / len(query) if len(query) > 0 else 0
        
        # Keyword frequency
        sql_keywords = ['select', 'update', 'delete', 'drop', 'create', 'alter', 'truncate', 'exec', 'union']
        keyword_freq = sum(1 for word in query.lower().split() if word in sql_keywords) / len(query.split()) if len(query.split()) > 0 else 0
        
        # Pattern matches
        pattern_matches = sum(1 for pattern in self.regex_patterns if re.search(pattern, query, re.IGNORECASE))
        
        # Query structure features
        has_union = 1 if 'union' in query.lower() else 0
        has_select = 1 if 'select' in query.lower() else 0
        has_from = 1 if 'from' in query.lower() else 0
        has_where = 1 if 'where' in query.lower() else 0
        
        # Additional features for web logs
        has_quote = 1 if any(c in query for c in "'\"") else 0
        has_comment = 1 if any(c in query for c in "--#/*") else 0
        has_parentheses = 1 if any(c in query for c in "()") else 0
        
        return {
            'char_freq': char_freq,
            'keyword_freq': keyword_freq,
            'pattern_matches': pattern_matches,
            'has_union': has_union,
            'has_select': has_select,
            'has_from': has_from,
            'has_where': has_where,
            'has_quote': has_quote,
            'has_comment': has_comment,
            'has_parentheses': has_parentheses
        }
